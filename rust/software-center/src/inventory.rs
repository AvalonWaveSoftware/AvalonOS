//! Blocking inventory operations. Call these functions from a worker, never the UI thread.
use std::{fs::{self, OpenOptions}, io::Read, os::unix::fs::OpenOptionsExt, path::{Path, PathBuf}, process::Command, time::Duration};
use nix::libc;
use crate::{process, sanitize::sanitize_text,
    ui::tabs::{docs_dialog::DocPackage, tab_installed::{InstalledItem, RemovalPlan}, tab_sources::{Source, Trust}}};

const MAX_ITEMS: usize = 2000;
const MAX_FIELD: usize = 512;

pub struct InstalledResult { pub items: Vec<InstalledItem>, pub failed_sources: Vec<String> }
pub struct SourcesResult { pub sources: Vec<Source>, pub failed: Vec<String> }

fn clean(s: &str) -> String {
    let mut end = s.len().min(MAX_FIELD);
    while !s.is_char_boundary(end) { end = end.saturating_sub(1); }
    let mut out = sanitize_text(&s[..end], false);
    if end < s.len() { out.push_str("…[truncated]"); }
    out
}
fn valid_key(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_FIELD && !s.starts_with('-') &&
        s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
}
fn flatpak_items(output: &str) -> (Vec<InstalledItem>, bool) {
    let mut items = Vec::new();
    let mut incomplete = false;
    for line in output.lines() {
        if items.len() >= MAX_ITEMS { incomplete = true; break; }
        if line.len() > 4096 { incomplete = true; continue; }
        let fields: Vec<_> = line.split('\t').take(6).collect();
        if fields.len() != 5 || !valid_key(fields[1]) { incomplete = true; continue; }
        let name = clean(if fields[0].is_empty() { fields[1] } else { fields[0] });
        let source = clean(fields[3]);
        items.push(InstalledItem { name: name.clone(), version: clean(fields[2]),
            source: if source.is_empty() { None } else { Some(source.clone()) },
            documentation: "Unknown".into(), kind: "flatpak".into(), key: fields[1].into(),
            protected_reason: None, docs: DocPackage { name, source, nevras: vec![], eligible: false, space: None, download: None } });
    }
    (items, incomplete)
}
const MAX_FILES: usize = 4000;
const MAX_FILE_BYTES: u64 = 65536;

// All filesystem inputs are bounded, including directories containing irrelevant entries.
fn files(dir: &Path, extension: &str) -> Result<(Vec<PathBuf>, bool), ()> {
    let mut found = Vec::new();
    let mut incomplete = false;
    let entries = fs::read_dir(dir).map_err(|_| ())?;
    for (index, entry) in entries.enumerate() {
        if index >= MAX_FILES { incomplete = true; break; }
        match entry {
            Ok(entry) if entry.path().extension().and_then(|s| s.to_str()) == Some(extension) => found.push(entry.path()),
            Ok(_) => (),
            Err(_) => incomplete = true,
        }
    }
    found.sort();
    Ok((found, incomplete))
}
fn read_file(path: &Path) -> Result<String, ()> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path).map_err(|_| ())?;
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES { return Err(()); }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES.saturating_add(1)).read_to_end(&mut bytes).map_err(|_| ())?;
    if bytes.len() as u64 > MAX_FILE_BYTES { return Err(()); }
    String::from_utf8(bytes).map_err(|_| ())
}
fn desktop_visible(text: &str) -> Result<bool, ()> {
    let mut section = false; let mut kind = None; let mut hidden = false;
    for line in text.lines() {
        if line.len() > 4096 { return Err(()); }
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') { section = line == "[Desktop Entry]"; continue; }
        if section {
            if let Some((key, value)) = line.split_once('=') {
                match key.trim() { "Type" => kind = Some(value.trim() == "Application"), "NoDisplay" => hidden = value.trim().eq_ignore_ascii_case("true"), _ => () }
            }
        }
    }
    Ok(kind == Some(true) && !hidden)
}
// Mirrors protected() in rust/sc-helper/src/apps.rs, including administrator patterns.
fn protected_patterns(root: &Path) -> Result<Vec<regex::Regex>, ()> {
    let mut patterns: Vec<String> = ["avalonos", "avalonos-*", "dnf5", "rpm", "systemd", "kernel*"].iter().map(|s| (*s).into()).collect();
    let dir = root.join("etc/dnf/protected.d");
    let paths = match files(&dir, "conf") {
        Ok(value) => Some(value),
        Err(()) if matches!(fs::metadata(&dir), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) => None,
        Err(()) => return Err(()),
    };
    if let Some((paths, incomplete)) = paths {
        if incomplete { return Err(()); }
        for path in paths {
            let text = read_file(&path)?;
            for line in text.lines() {
                let pattern = line.split('#').next().unwrap_or("").trim();
                if !pattern.is_empty() {
                    if patterns.len() >= MAX_FILES || pattern.len() > 255 { return Err(()); }
                    patterns.push(pattern.into());
                }
            }
        }
    }
    let mut result = Vec::new();
    for pattern in patterns {
        if pattern.len() > 255 || !pattern.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-*?".contains(&b)) { return Err(()); }
        let expression = format!("^{}$", regex::escape(&pattern).replace("\\*", ".*").replace("\\?", "."));
        result.push(regex::Regex::new(&expression).map_err(|_| ())?);
    }
    Ok(result)
}
fn docs_skipped(root: &Path) -> Option<bool> {
    let text = read_file(&root.join("etc/dnf/libdnf5.conf.d/50-avalonos-optimize.conf")).ok()?;
    let mut value = None;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some((key, flags)) = line.split_once('=') {
            if key.trim() == "tsflags" { value = Some(flags.split(',').any(|flag| flag.trim() == "nodocs")); }
        }
    }
    value
}
fn rpm_items(root: &Path, run: &dyn Fn(&str, &[String]) -> Result<(i32, String), ()>) -> (Vec<InstalledItem>, bool) {
    let (paths, mut incomplete) = match files(&root.join("usr/share/applications"), "desktop") { Ok(v) => v, Err(()) => return (Vec::new(), true) };
    let patterns = protected_patterns(root);
    if patterns.is_err() { incomplete = true; }
    let skipped = docs_skipped(root);
    let mut visible = Vec::new();
    for path in paths {
        match read_file(&path).and_then(|text| desktop_visible(&text)) {
            Ok(true) => if let Some(path) = path.to_str() { visible.push(path.to_owned()); } else { incomplete = true; },
            Ok(false) => (), Err(()) => incomplete = true,
        }
    }
    let mut items: Vec<InstalledItem> = Vec::new();
    for batch in visible.chunks(100) {
        let mut args: Vec<String> = ["-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n", "--"].iter().map(|s| (*s).into()).collect();
        args.extend_from_slice(batch);
        match run("/usr/bin/rpm", &args) {
            Ok((code, output)) => {
                if code != 0 { incomplete = true; }
                for line in output.lines() {
                    if line.len() > 4096 { incomplete = true; continue; }
                    let Some((name, version)) = line.split_once('\t') else { incomplete = true; continue; };
                    if !valid_key(name) || name.contains('/') || version.contains('\t') { incomplete = true; continue; }
                    if items.iter().any(|item| item.key == name) { continue; }
                    if items.len() >= MAX_ITEMS { incomplete = true; break; }
                    let documentation = if root.join("usr/share/doc").join(name).is_dir() { "Installed" } else if skipped == Some(true) { "Skipped" } else { "Unknown" };
                    let protected_reason = match &patterns {
                        Ok(patterns) if patterns.iter().any(|p| p.is_match(name)) => Some("Protected package rule".into()),
                        Err(()) => Some("Protected package rules unavailable".into()), _ => None,
                    };
                    let display = clean(name);
                    items.push(InstalledItem { name: display.clone(), version: clean(version), source: None, documentation: documentation.into(), kind: "rpm".into(), key: name.into(), protected_reason, docs: DocPackage { name: display, source: String::new(), nevras: vec![], eligible: false, space: None, download: None } });
                }
            }, Err(()) => incomplete = true,
        }
    }
    (items, incomplete)
}
fn installed_with(root: &Path, run: &dyn Fn(&str, &[String]) -> Result<(i32, String), ()>) -> InstalledResult {
    let (mut items, incomplete) = rpm_items(root, run);
    let mut failed_sources = Vec::new();
    if incomplete { failed_sources.push("RPM (some entries unavailable or truncated)".into()); }
    let args: Vec<String> = ["list", "--app", "--system", "--columns=name,application,version,origin,branch"].iter().map(|s| (*s).into()).collect();
    match run("/usr/bin/flatpak", &args) {
        Ok((0, text)) => { let (found, incomplete) = flatpak_items(&text); items.extend(found); if incomplete { failed_sources.push("Flatpak (some entries unavailable or truncated)".into()); } },
        _ => failed_sources.push("Flatpak".into()),
    }
    InstalledResult { items, failed_sources }
}
fn run_process(program: &str, args: &[String]) -> Result<(i32, String), ()> {
    process::run(Command::new(program).args(args), Duration::from_secs(30)).map(|o| (o.code, o.stdout)).map_err(|_| ())
}
pub fn load_installed(demo: bool) -> InstalledResult {
    if demo {
        let (items, _) = flatpak_items("Example App\torg.example.App\t1.0\tflathub\tstable\n");
        return InstalledResult { items, failed_sources: vec![] };
    }
    installed_with(Path::new("/"), &run_process)
}

fn host(address: &str) -> String {
    let authority = address.split_once("://").map(|(_, s)| s).unwrap_or(address).split('/').next().unwrap_or("");
    clean(authority.rsplit('@').next().unwrap_or(""))
}
fn source(id: &str, name: &str, address: &str, enabled: bool, flatpak: bool, trust: Trust, metadata_signed: Option<bool>) -> Option<Source> {
    if !valid_key(id) { return None; }
    let built_in = !flatpak && ["fedora", "updates", "avalonos"].contains(&id);
    Some(Source { name: clean(if name.is_empty() { id } else { name }), id: id.into(), host: host(address), address: clean(address), enabled, built_in, flatpak, trust, metadata_signed, fingerprint: None })
}
fn bool_value(value: &str) -> Option<bool> { match value.trim() { "1" | "True" | "true" | "yes" => Some(true), "0" | "False" | "false" | "no" => Some(false), _ => None } }
fn parse_repos(text: &str) -> (Vec<Source>, bool) {
    let mut sources = Vec::new(); let mut incomplete = false;
    let mut id = String::new(); let mut name = String::new(); let mut address = String::new();
    let mut enabled = None; let mut gpg = None; let mut metadata = None;
    let flush = |sources: &mut Vec<Source>, incomplete: &mut bool, id: &str, name: &str, address: &str, enabled: Option<bool>, gpg: Option<bool>, metadata: Option<bool>| {
        if id.is_empty() { return; }
        if sources.len() >= MAX_ITEMS { *incomplete = true; return; }
        let trust = if gpg == Some(false) { Trust::NotChecked } else { Trust::Unknown };
        if let (Some(enabled), Some(s)) = (enabled, source(id, name, address, enabled.unwrap_or(false), false, trust, metadata)) { let _ = enabled; sources.push(s); } else { *incomplete = true; }
    };
    for line in text.lines() {
        if line.len() > 4096 { incomplete = true; continue; }
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            flush(&mut sources, &mut incomplete, &id, &name, &address, enabled, gpg, metadata);
            id = line[1..line.len().saturating_sub(1)].chars().take(MAX_FIELD + 1).collect(); name.clear(); address.clear(); enabled = None; gpg = None; metadata = None;
        } else if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            match key.trim() { "name" => name = value.chars().take(MAX_FIELD + 1).collect(), "baseurl" | "metalink" | "mirrorlist" if address.is_empty() => address = value.chars().take(MAX_FIELD + 1).collect(), "enabled" => enabled = bool_value(value), "gpgcheck" => gpg = bool_value(value), "repo_gpgcheck" => metadata = bool_value(value), _ => {} }
        }
    }
    flush(&mut sources, &mut incomplete, &id, &name, &address, enabled, gpg, metadata);
    (sources, incomplete)
}
fn parse_remotes(text: &str) -> (Vec<Source>, bool) {
    let mut sources = Vec::new(); let mut incomplete = false;
    for line in text.lines() {
        if sources.len() >= MAX_ITEMS { incomplete = true; break; }
        if line.len() > 4096 { incomplete = true; continue; }
        let fields: Vec<_> = line.split('\t').take(6).collect();
        if fields.len() != 2 && fields.len() != 5 { incomplete = true; continue; }
        let options: Vec<_> = fields.get(4).unwrap_or(&"").split(',').map(str::trim).collect();
        let trust = if options.contains(&"no-gpg-verify") { Trust::NotChecked } else { Trust::Unknown };
        if let Some(s) = source(fields[0], fields[0], fields[1], !options.contains(&"disabled"), true, trust, None) { sources.push(s); } else { incomplete = true; }
    }
    (sources, incomplete)
}
fn repo_files(root: &Path) -> Result<(String, bool), ()> {
    let (paths, mut incomplete) = files(&root.join("etc/yum.repos.d"), "repo")?;
    let mut result = String::new();
    for path in paths {
        match read_file(&path) {
            Ok(data) if result.len().saturating_add(data.len()).saturating_add(1) <= 8 * 1024 * 1024 => { result.push_str(&data); result.push('\n'); },
            _ => incomplete = true,
        }
    }
    Ok((result, incomplete))
}
fn sources_from(repos: Result<String, ()>, remotes: Result<String, ()>) -> SourcesResult {
    let mut result = SourcesResult { sources: Vec::new(), failed: Vec::new() };
    for (label, data, parser) in [("RPM repositories", repos, parse_repos as fn(&str) -> (Vec<Source>, bool)), ("Flatpak remotes", remotes, parse_remotes)] {
        match data { Ok(data) => { let (items, incomplete) = parser(&data); result.sources.extend(items); if incomplete { result.failed.push(format!("{label} (some entries unavailable or truncated)")); } }, Err(()) => result.failed.push(label.into()) }
    }
    result
}
fn sources_with(root: &Path, run: &dyn Fn(&str, &[String]) -> Result<(i32, String), ()>) -> SourcesResult {
    let repos = repo_files(root);
    let incomplete = repos.as_ref().map(|(_, incomplete)| *incomplete).unwrap_or(false);
    let args: Vec<String> = ["remotes", "--system", "--columns=name,url"].iter().map(|s| (*s).into()).collect();
    let remotes = match run("/usr/bin/flatpak", &args) { Ok((0, text)) => Ok(text), _ => Err(()) };
    let mut result = sources_from(repos.map(|(text, _)| text), remotes);
    if incomplete { result.failed.push("RPM repositories (some entries unavailable or truncated)".into()); }
    result
}
pub fn load_sources(demo: bool) -> SourcesResult {
    if demo { return sources_from(Ok("[fedora]\nname=Fedora\nenabled=1\ngpgcheck=1\nbaseurl=https://example.org/repo\n".into()), Ok("flathub\thttps://flathub.org/repo\n".into())); }
    sources_with(Path::new("/"), &run_process)
}
const MAX_PLAN_ENTRIES: usize = 100;
const PLAN_ERROR: &str = "Removal plan unavailable";
type PlanRunner<'a> = dyn Fn(&str, &[String]) -> Result<(i32, String, String), ()> + 'a;

fn plan_query(run: &PlanRunner<'_>, program: &str, args: &[&str]) -> Result<(i32, String, String), String> {
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let result = run(program, &args).map_err(|_| PLAN_ERROR.to_string())?;
    if result.1.len() > 8 * 1024 * 1024 || result.2.len() > 8 * 1024 * 1024 { return Err(PLAN_ERROR.into()); }
    Ok(result)
}
fn successful(result: (i32, String, String)) -> Result<String, String> {
    if result.0 != 0 || !result.2.trim().is_empty() { return Err(PLAN_ERROR.into()); }
    Ok(result.1)
}
fn capped(lines: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut result = Vec::new();
    let mut omitted = 0usize;
    for line in lines {
        let line = clean(&line);
        if line.is_empty() || !seen.insert(line.clone()) { continue; }
        if result.len() < MAX_PLAN_ENTRIES { result.push(line); } else { omitted += 1; }
    }
    if omitted > 0 { result.push(format!("... and {omitted} more")); }
    result
}
// Flatpak 1.18 --show-size prints the installed size as decimal bytes.
fn flatpak_size(text: &str) -> Option<u64> {
    let value = text.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) { return None; }
    value.parse().ok()
}
fn removal_plan_with(demo: bool, key: &str, kind: &str, run: &PlanRunner<'_>) -> Result<RemovalPlan, String> {
    if !valid_key(key) || !["rpm", "flatpak"].contains(&kind) { return Err("Invalid package selection".into()); }
    if demo { return Ok(RemovalPlan { key: key.into(), effects: vec!["Example component".into()], exceptions: vec![], download: Some(0), freed: Some(1_000_000) }); }
    let mut plan = RemovalPlan { key: key.into(), effects: vec![], exceptions: vec![], download: Some(0), freed: None };
    if kind == "flatpak" {
        let output = successful(plan_query(run, "/usr/bin/flatpak", &["info", "--system", "--show-size", "--", key])?)?;
        plan.freed = Some(flatpak_size(output.trim()).ok_or_else(|| PLAN_ERROR.to_string())?);
        return Ok(plan);
    }
    let size = successful(plan_query(run, "/usr/bin/rpm", &["-q", "--qf", "%{SIZE}\n", "--", key])?)?;
    let mut total = Some(0u64); let mut count = 0usize;
    for line in size.lines() {
        count += 1;
        total = total.and_then(|n| line.trim().parse::<u64>().ok().and_then(|v| n.checked_add(v)));
    }
    if count == 0 { return Err(PLAN_ERROR.into()); }
    plan.freed = total;
    let (code, output, stderr) = plan_query(run, "/usr/bin/rpm", &["-q", "--whatrequires", "--qf", "%{NAME}\n", "--", key])?;
    if code == 0 && stderr.trim().is_empty() {
        plan.effects = capped(output.lines().map(str::to_owned).collect());
    } else if code == 1 && format!("{}{}", output, stderr).trim().starts_with("no package requires ") {
        // rpm reports no dependants with status 1.
    } else { return Err(PLAN_ERROR.into()); }
    let (code, output, stderr) = plan_query(run, "/usr/bin/rpm", &["-V", "--noscripts", "--", key])?;
    if (code != 0 && code != 1) || !stderr.trim().is_empty() || (code == 1 && output.trim().is_empty()) { return Err(PLAN_ERROR.into()); }
    let mut exceptions = Vec::new();
    for line in output.lines() {
        let bytes = line.as_bytes();
        // rpm uses nine flags, two spaces, a file-type marker, a space, and a path.
        if line.starts_with("missing   ") { continue; }
        if bytes.len() < 14 || !line.is_char_boundary(13) || bytes[9] != b' ' || bytes[10] != b' ' || bytes[12] != b' ' { return Err(PLAN_ERROR.into()); }
        if bytes[11] == b'c' && (bytes[0] == b'S' || bytes[2] == b'5') {
            exceptions.push(format!("Modified configuration may be saved as .rpmsave: {}", &line[13..]));
        }
    }
    let files = successful(plan_query(run, "/usr/bin/rpm", &["-q", "--qf", "[%{FILENAMES}\t%{FILEFLAGS}\n]", "--", key])?)?;
    for line in files.lines() {
        let (path, flags) = line.split_once('\t').ok_or_else(|| PLAN_ERROR.to_string())?;
        let flags = flags.parse::<u64>().map_err(|_| PLAN_ERROR.to_string())?;
        if flags & 1 == 0 && (path.starts_with("/home/") || path.starts_with("/root/")) { exceptions.push(format!("Package file removed: {path}")); }
    }
    plan.exceptions = capped(exceptions);
    Ok(plan)
}
pub fn removal_plan(demo: bool, key: &str, kind: &str) -> Result<RemovalPlan, String> {
    removal_plan_with(demo, key, kind, &|program, args| {
        process::run(Command::new(program).args(args), Duration::from_secs(30))
            .map(|o| (o.code, o.stdout, o.stderr)).map_err(|_| ())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!("sc-inventory-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
            fs::create_dir(&path).unwrap(); Self(path)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TestDir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    #[test] fn flatpak_mapping_and_partial_failure() {
        let dir = TestDir::new();
        let result = installed_with(dir.path(), &|_, _| Ok((0, "App\torg.example.App\t1\tflathub\tstable\n".into())));
        assert_eq!(result.items[0].key, "org.example.App"); assert_eq!(result.failed_sources.len(), 1);
        assert_eq!(installed_with(dir.path(), &|_, _| Err(())).failed_sources.len(), 2);
    }
    #[test] fn rpm_and_sources_fixtures() {
        let dir = TestDir::new(); let root = dir.path();
        fs::create_dir_all(root.join("usr/share/applications")).unwrap();
        fs::create_dir_all(root.join("etc/dnf/protected.d")).unwrap();
        fs::create_dir_all(root.join("etc/dnf/libdnf5.conf.d")).unwrap();
        fs::create_dir_all(root.join("etc/yum.repos.d")).unwrap();
        fs::write(root.join("usr/share/applications/a.desktop"), "[Desktop Entry]\nType=Application\n").unwrap();
        fs::write(root.join("usr/share/applications/b.desktop"), "[Desktop Entry]\nType=Application\nNoDisplay=true\n").unwrap();
        fs::write(root.join("etc/dnf/protected.d/local.conf"), "demo*\n").unwrap();
        fs::write(root.join("etc/dnf/libdnf5.conf.d/50-avalonos-optimize.conf"), "tsflags=nodocs\n").unwrap();
        fs::write(root.join("etc/yum.repos.d/test.repo"), "[fedora]\nenabled=1\nbaseurl=https://example.org\n").unwrap();
        let run = |program: &str, args: &[String]| { if program.ends_with("rpm") { assert_eq!(args.len(), 5); Ok((0, "demo\t1-1\n".into())) } else { Ok((0, "remote\thttps://example.org\n".into())) } };
        let (items, failed) = rpm_items(root, &run); assert!(!failed); assert_eq!(items.len(), 1); assert_eq!(items[0].documentation, "Skipped"); assert!(items[0].protected_reason.is_some());
        let sources = sources_with(root, &run); assert_eq!(sources.sources.len(), 2); assert!(sources.failed.is_empty());
    }
    #[test] fn rpm_batches_and_partial_errors() {
        let dir = TestDir::new();
        let apps = dir.path().join("usr/share/applications"); fs::create_dir_all(&apps).unwrap();
        for n in 0..101 { fs::write(apps.join(format!("{n}.desktop")), "[Desktop Entry]\nType=Application\n").unwrap(); }
        let calls = std::cell::Cell::new(0);
        let (items, incomplete) = rpm_items(dir.path(), &|_, args| {
            assert!(args.len() <= 104); calls.set(calls.get() + 1);
            if calls.get() == 1 { Ok((0, "kernel-core\t1-1\n".into())) } else { Err(()) }
        });
        assert_eq!(calls.get(), 2); assert!(incomplete); assert_eq!(items.len(), 1); assert!(items[0].protected_reason.is_some());
    }
    #[test] fn source_mapping_and_sanitization() {
        let result = sources_from(Ok("[fedora]\nname=Fed\u{1b}ora\nenabled=0\ngpgcheck=0\nbaseurl=https://example.org/path\n".into()), Err(()));
        assert_eq!(result.sources[0].name, "Fedora"); assert!(result.sources[0].built_in); assert_eq!(result.sources[0].trust, Trust::NotChecked); assert_eq!(result.failed.len(), 1);
    }
    #[test] fn caps_and_demo() {
        let long = "x".repeat(600); assert!(clean(&long).contains("[truncated]"));
        let lines = "A\torg.example.App\t1\tremote\tstable\n".repeat(MAX_ITEMS + 1);
        let (items, incomplete) = flatpak_items(&lines); assert_eq!(items.len(), MAX_ITEMS); assert!(incomplete);
        assert!(!load_installed(true).items.is_empty()); assert_eq!(load_sources(true).sources.len(), 2);
        assert!(removal_plan_with(false, "x", "rpm", &|_, _| Err(())).is_err());
    }
    fn fake_rpm(args: &[String], requires: &str, verify: &str, files: &str) -> Result<(i32, String, String), ()> {
        if args.iter().any(|s| s == "%{SIZE}\n") { Ok((0, "12\n30\n".into(), String::new())) }
        else if args.iter().any(|s| s == "--whatrequires") {
            if requires.is_empty() { Ok((1, "no package requires notes\n".into(), String::new())) }
            else { Ok((0, requires.into(), String::new())) }
        } else if args[0] == "-V" { Ok((if verify.is_empty() { 0 } else { 1 }, verify.into(), String::new())) }
        else { Ok((0, files.into(), String::new())) }
    }
    #[test] fn removal_rpm_queries_and_exceptions() {
        let run = |_: &str, a: &[String]| fake_rpm(a, "dependent\ndependent\nother\n", "S.5......  c /etc/notes.conf\n", "/home/user/file\t0\n/root/config\t1\n");
        let p = removal_plan_with(false, "notes", "rpm", &run).unwrap();
        assert_eq!(p.freed, Some(42)); assert_eq!(p.download, Some(0)); assert_eq!(p.effects, vec!["dependent", "other"]);
        assert_eq!(p.exceptions.len(), 2); assert!(p.exceptions[0].contains(".rpmsave")); assert!(p.exceptions[1].contains("/home/user/file"));
        let empty = removal_plan_with(false, "notes", "rpm", &|_, a| fake_rpm(a, "", "", "")).unwrap();
        assert!(empty.effects.is_empty()); assert!(empty.exceptions.is_empty());
    }
    #[test] fn removal_failures_and_bounds() {
        assert!(removal_plan_with(false, "-bad", "rpm", &|_, _| panic!("invalid key ran query")).is_err());
        assert!(removal_plan_with(false, "notes", "invalid", &|_, _| panic!("invalid kind ran query")).is_err());
        assert!(removal_plan_with(false, "notes", "rpm", &|_, _| Err(())).is_err());
        let deps = (0..MAX_PLAN_ENTRIES + 3).map(|i| format!("dep{i}\n")).collect::<String>();
        let p = removal_plan_with(false, "notes", "rpm", &|_, a| fake_rpm(a, &deps, "", "")).unwrap();
        assert_eq!(p.effects.len(), MAX_PLAN_ENTRIES + 1); assert_eq!(p.effects[MAX_PLAN_ENTRIES], "... and 3 more");
        let p = removal_plan_with(false, "notes", "rpm", &|_, a| fake_rpm(a, "dep\u{1b}name\n", "", "")).unwrap();
        assert!(!p.effects[0].contains('\u{1b}'));
    }
    #[test] fn removal_flatpak_and_demo() {
        let p = removal_plan_with(false, "org.example.App", "flatpak", &|program, args| {
            assert_eq!(program, "/usr/bin/flatpak"); assert!(args.contains(&"--show-size".to_string()));
            Ok((0, "1250000\n".into(), String::new()))
        }).unwrap();
        assert_eq!(p.freed, Some(1_250_000)); assert!(p.effects.is_empty()); assert!(p.exceptions.is_empty());
        assert!(removal_plan_with(false, "org.example.App", "flatpak", &|_, _| Ok((0, "bad".into(), String::new()))).is_err());
        assert_eq!(removal_plan_with(true, "notes", "rpm", &|_, _| panic!("demo ran query")).unwrap().freed, Some(1_000_000));
    }

}
