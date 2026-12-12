//! Blocking inventory operations. Call these functions from a worker, never the UI thread.
use std::{process::Command, time::Duration};
use crate::{helper_client::{self, Wrapper}, process, sanitize::sanitize_text,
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
fn installed_with_flatpak(result: Result<String, ()>) -> InstalledResult {
    // The existing dnf backend does not expose installed packages or their file lists.
    let mut failed_sources = vec!["RPM".into()];
    let mut items = Vec::new();
    match result {
        Ok(text) => { let (found, incomplete) = flatpak_items(&text); items = found; if incomplete { failed_sources.push("Flatpak (some entries unavailable or truncated)".into()); } },
        Err(()) => failed_sources.push("Flatpak".into()),
    }
    InstalledResult { items, failed_sources }
}
pub fn load_installed(demo: bool) -> InstalledResult {
    if demo {
        let (items, _) = flatpak_items("Example App\torg.example.App\t1.0\tflathub\tstable\n");
        return InstalledResult { items, failed_sources: vec![] };
    }
    let output = process::run(Command::new("/usr/bin/flatpak").args(["list", "--app", "--system", "--columns=name,application,version,origin,branch"]), Duration::from_secs(30));
    installed_with_flatpak(match output { Ok(o) if o.code == 0 => Ok(o.stdout), _ => Err(()) })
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
        if fields.len() != 5 { incomplete = true; continue; }
        let options: Vec<_> = fields[4].split(',').map(str::trim).collect();
        let trust = if options.contains(&"no-gpg-verify") { Trust::NotChecked } else { Trust::Unknown };
        if let Some(s) = source(fields[0], fields[0], fields[1], !options.contains(&"disabled"), true, trust, None) { sources.push(s); } else { incomplete = true; }
    }
    (sources, incomplete)
}
fn helper_output(verb: &str) -> Result<String, ()> {
    match helper_client::call(Wrapper::Source, verb, &serde_json::json!({})) {
        Ok(out) if out.success => out.result.get("detail").and_then(|d| d.get("output")).and_then(|v| v.as_str()).map(str::to_owned).ok_or(()),
        _ => Err(()),
    }
}
fn sources_from(repos: Result<String, ()>, remotes: Result<String, ()>) -> SourcesResult {
    let mut result = SourcesResult { sources: Vec::new(), failed: Vec::new() };
    for (label, data, parser) in [("RPM repositories", repos, parse_repos as fn(&str) -> (Vec<Source>, bool)), ("Flatpak remotes", remotes, parse_remotes)] {
        match data { Ok(data) => { let (items, incomplete) = parser(&data); result.sources.extend(items); if incomplete { result.failed.push(format!("{label} (some entries unavailable or truncated)")); } }, Err(()) => result.failed.push(label.into()) }
    }
    result
}
pub fn load_sources(demo: bool) -> SourcesResult {
    if demo { return sources_from(Ok("[fedora]\nname=Fedora\nenabled=1\ngpgcheck=1\nbaseurl=https://example.org/repo\n".into()), Ok("flathub\thttps://flathub.org/repo\t\t\t\n".into())); }
    sources_from(helper_output("repo-list"), helper_output("remote-list"))
}
pub fn removal_plan(_demo: bool, _key: &str, _kind: &str) -> Result<RemovalPlan, String> {
    // sc-apps implements no read-only remove-plan verb.
    Err("Removal plan unavailable".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn flatpak_mapping_and_partial_failure() {
        let result = installed_with_flatpak(Ok("App\torg.example.App\t1\tflathub\tstable\n".into()));
        assert_eq!(result.items[0].key, "org.example.App"); assert_eq!(result.failed_sources, vec!["RPM"]);
        assert_eq!(installed_with_flatpak(Err(())).failed_sources.len(), 2);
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
        assert!(removal_plan(false, "x", "rpm").is_err());
    }
}
