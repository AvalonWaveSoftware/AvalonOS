//! Read-only catalog acquisition. Call `load_catalog` on a worker thread, not the UI thread.
use std::{collections::{BTreeMap, BTreeSet}, fs, io::Read, path::Path, process::Command, time::Duration};
use regex::Regex;
use crate::{process, sanitize::sanitize_text, ui::tabs::{tab_browse::{AppEntry, Kind}, tab_categories::Category}};

const MAX_APPS: usize = 10_000;
const MAX_FILES: usize = 128;
const MAX_FILE: u64 = 8 * 1024 * 1024;
const MAX_FIELD: usize = 512;
const MAX_CATEGORIES: usize = 32;

#[derive(Clone, Debug)]
pub struct CatalogApp { pub entry: AppEntry, pub categories: Vec<String> }
#[derive(Clone, Debug)]
pub struct CatalogResult { pub apps: Vec<CatalogApp>, pub failed_sources: Vec<String> }

fn clean(s: &str) -> String {
    // Limit before sanitizing as well as after it (markup escaping can expand text).
    let mut end = s.len().min(MAX_FIELD);
    while !s.is_char_boundary(end) { end = end.saturating_sub(1); }
    let mut value = sanitize_text(&s[..end], false);
    if end < s.len() { value.push('…'); }
    value
}
fn bounded(s: &str) -> String {
    let mut end = s.len().min(MAX_FIELD);
    while !s.is_char_boundary(end) { end = end.saturating_sub(1); }
    let mut value = s[..end].to_owned();
    if end < s.len() { value.push('…'); }
    value
}
fn entry(name: &str, id: &str, summary: &str, source: &str, kind: Kind, status: &str, version: &str) -> AppEntry {
    AppEntry { name: bounded(name), id: bounded(id), summary: bounded(summary), source: bounded(source), kind,
        status: bounded(status), version: bounded(version), download: "unknown".into(), disk: "unknown".into(),
        requirements: String::new(), components: Vec::new(), docs_available: false }
}
trait CatalogSource { fn load(&mut self) -> Result<(Vec<CatalogApp>, Vec<String>), String>; }
fn collect_sources(rpm: &mut dyn CatalogSource, flatpak: &mut dyn CatalogSource) -> CatalogResult {
    let mut result = CatalogResult { apps: Vec::new(), failed_sources: Vec::new() };
    collect_source(&mut result, "RPM", rpm);
    collect_source(&mut result, "Flatpak", flatpak);
    result
}
fn collect_source(result: &mut CatalogResult, name: &str, source: &mut dyn CatalogSource) {
    match source.load() {
        Ok((apps, warnings)) => {
            for warning in warnings.into_iter().take(4) { result.failed_sources.push(format!("{name}: {}", clean(&warning))); }
            let available = MAX_APPS.saturating_sub(result.apps.len());
            if apps.len() > available { result.failed_sources.push(format!("{name}: catalog truncated")); }
            for mut app in apps.into_iter().take(available) {
                // Sources and test doubles have the same trust boundary.
                let e = &mut app.entry;
                e.name = clean(&e.name); e.id = clean(&e.id); e.summary = clean(&e.summary);
                e.source = clean(&e.source); e.status = clean(&e.status); e.version = clean(&e.version);
                e.download = clean(&e.download); e.disk = clean(&e.disk); e.requirements = clean(&e.requirements);
                e.components = std::mem::take(&mut e.components).into_iter().take(MAX_CATEGORIES).map(|s| clean(&s)).collect();
                app.categories = app.categories.into_iter().take(MAX_CATEGORIES).map(|s| clean(&s)).collect();
                result.apps.push(app);
            }
        }
        Err(error) => result.failed_sources.push(format!("{name}: {}", clean(&error))),
    }
}

/// Synchronous I/O: invoke from a worker and send the result to the UI over a channel.
pub fn load_catalog(demo: bool) -> CatalogResult {
    if demo { return collect_sources(&mut Demo(false), &mut Demo(true)); }
    collect_sources(&mut AppStream, &mut Flatpak)
}

pub fn categories_from(apps: &[CatalogApp]) -> Vec<Category> {
    let mut groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for app in apps.iter().take(MAX_APPS) {
        let name = clean(&app.entry.name);
        let mut found = false;
        for category in app.categories.iter().take(MAX_CATEGORIES) {
            let category = clean(category);
            if !category.trim().is_empty() { groups.entry(category).or_default().insert(name.clone()); found = true; }
        }
        if !found { groups.entry("Other".into()).or_default().insert(name); }
    }
    groups.into_iter().map(|(name, apps)| Category { name, apps: apps.into_iter().collect() }).collect()
}

struct Demo(bool);
impl CatalogSource for Demo {
    fn load(&mut self) -> Result<(Vec<CatalogApp>, Vec<String>), String> {
        if self.0 { return Err("demo source unavailable".into()); }
        Ok(([( "Canvas", "Graphics"), ("Editor", "Development"), ("Files", "Utility"),
            ("Paint", "Graphics"), ("Terminal", "Development"), ("Writer", "Utility")].into_iter().map(|(name, category)|
            CatalogApp { entry: entry(name, name, "Demo application", "Fedora", Kind::Rpm, "Available", "1.0"), categories: vec![category.into()] }).collect(), Vec::new()))
    }
}

struct Flatpak;
impl CatalogSource for Flatpak {
    fn load(&mut self) -> Result<(Vec<CatalogApp>, Vec<String>), String> {
        let mut apps = Vec::new();
        let mut failures = Vec::new();
        for installation in ["system", "user"] {
            let run = |args: &[&str]| process::run(Command::new("/usr/bin/flatpak").args(args), Duration::from_secs(60)).map_err(|e| e.to_string());
            let flag = if installation == "system" { "--system" } else { "--user" };
            let installed = run(&["list", "--app", flag, "--columns=application,origin"]);
            let mut installed_known = true;
            let installed = match installed {
                Ok(out) if out.code == 0 => out.stdout.lines().take(MAX_APPS).filter_map(|line| line.split_once('\t')).map(|(id, origin)| (clean(id), clean(origin))).collect::<BTreeSet<_>>(),
                Ok(out) => { installed_known = false; failures.push(format!("{installation} installed list: {}", clean(&out.stderr))); BTreeSet::new() },
                Err(e) => { installed_known = false; failures.push(format!("{installation} installed list: {}", clean(&e))); BTreeSet::new() },
            };
            match run(&["remote-ls", "--app", flag, "--columns=application,name,description,origin,version"]) {
                Ok(out) if out.code == 0 => {
                    for line in out.stdout.lines() {
                        if apps.len() >= MAX_APPS { failures.push("catalog truncated".into()); break; }
                        let mut fields = line.split('\t');
                        let id = fields.next().unwrap_or("").trim(); let name = fields.next().unwrap_or("").trim();
                        let summary = fields.next().unwrap_or("").trim(); let origin = fields.next().unwrap_or("").trim(); let version = fields.next().unwrap_or("").trim();
                        if id.is_empty() { continue; }
                        let status = if !installed_known { "unknown" } else if installed.contains(&(clean(id), clean(origin))) { "Installed" } else { "Available" };
                        apps.push(CatalogApp { entry: entry(if name.is_empty() { id } else { name }, id, summary, if origin.is_empty() { "Flatpak" } else { origin }, Kind::Flatpak, status, if version.is_empty() { "unknown" } else { version }), categories: Vec::new() });
                    }
                }
                Ok(out) => failures.push(format!("{installation}: {}", clean(&out.stderr))),
                Err(e) => failures.push(format!("{installation}: {}", clean(&e))),
            }
        }
        Ok((apps, failures))
    }
}

// AppStream metadata is parsed as bounded, non-recursive component fragments.
struct AppStream;
impl CatalogSource for AppStream {
    fn load(&mut self) -> Result<(Vec<CatalogApp>, Vec<String>), String> { appstream_at(Path::new("/")) }
}
fn appstream_at(root: &Path) -> Result<(Vec<CatalogApp>, Vec<String>), String> {
    let component = Regex::new(r#"(?s)<component\s+[^>]*type=["'](?:desktop-application|console-application)["'][^>]*>.*?</component\s*>"#).map_err(|e| e.to_string())?;
    let field = Regex::new(r"(?s)<(id|pkgname|name|summary|category)(?:\s[^>]*)?>([^<]*)</(?:id|pkgname|name|summary|category)\s*>").map_err(|e| e.to_string())?;
    let mut paths = Vec::new();
    for dir in ["usr/share/swcatalog/xml", "var/cache/swcatalog"] {
        let p = root.join(dir);
        if p.exists() { paths.push((p, 0usize)); }
    }
    let mut files = 0usize; let mut apps = Vec::new(); let mut errors = Vec::new();
    while let Some((path, depth)) = paths.pop() {
        if files >= MAX_FILES { errors.push("file limit reached".to_owned()); break; }
        if path.is_dir() {
            match fs::read_dir(&path) {
                Ok(entries) => for item in entries.take(MAX_FILES) {
                    match item { Ok(item) => { let p = item.path(); if p.is_dir() && depth < 2 { paths.push((p, depth.saturating_add(1))); } else if p.extension().is_some_and(|e| e == "xml" || e == "gz") { paths.push((p, depth)); } }, Err(e) => errors.push(e.to_string()) }
                },
                Err(e) => errors.push(e.to_string()),
            }
            continue;
        }
        files = files.saturating_add(1);
        if path.extension().is_some_and(|e| e == "gz") { errors.push("compressed AppStream metadata unsupported".into()); continue; }
        let read = fs::File::open(&path).and_then(|f| { let mut bytes = Vec::new(); f.take(MAX_FILE.saturating_add(1)).read_to_end(&mut bytes)?; Ok(bytes) });
        let bytes = match read { Ok(b) if b.len() as u64 <= MAX_FILE => b, Ok(_) => { errors.push("AppStream file exceeds limit".into()); continue; }, Err(e) => { errors.push(e.to_string()); continue; } };
        let text = String::from_utf8_lossy(&bytes);
        for fragment in component.find_iter(&text) {
            if apps.len() >= MAX_APPS { errors.push("catalog truncated".into()); break; }
            let (mut id, mut pkg, mut name, mut summary) = (String::new(), String::new(), String::new(), String::new());
            let mut categories = Vec::new();
            for c in field.captures_iter(fragment.as_str()).take(128) {
                let value = xml_text(c.get(2).map_or("", |m| m.as_str()));
                match c.get(1).map_or("", |m| m.as_str()) {
                    "id" if id.is_empty() => id = value, "pkgname" if pkg.is_empty() => pkg = value,
                    "name" if name.is_empty() => name = value, "summary" if summary.is_empty() => summary = value,
                    "category" if categories.len() < MAX_CATEGORIES => categories.push(value), _ => {}
                }
            }
            if id.is_empty() && pkg.is_empty() { continue; }
            let key = if pkg.is_empty() { &id } else { &pkg };
            apps.push(CatalogApp { entry: entry(if name.is_empty() { key } else { &name }, key, &summary, "RPM", Kind::Rpm, "Available", "unknown"), categories });
        }
    }
    if files == 0 { errors.push("no AppStream catalog files found".into()); }
    Ok((apps, errors))
}
fn xml_text(value: &str) -> String {
    let s = bounded(value.trim());
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake(Result<(Vec<CatalogApp>, Vec<String>), String>);
    impl CatalogSource for Fake {
        fn load(&mut self) -> Result<(Vec<CatalogApp>, Vec<String>), String> { self.0.clone() }
    }
    fn app(name: &str, categories: &[&str]) -> CatalogApp {
        CatalogApp { entry: entry(name, "id", "summary\u{1b}", "repo", Kind::Rpm, "Available", "1"), categories: categories.iter().map(|v| (*v).into()).collect() }
    }
    #[test]
    fn mapping_sanitizes_and_preserves_other_source_on_failure() {
        let mut rpm = Fake(Err("broken\u{1b}".into()));
        let mut item = app("A\u{1b}", &["Utility\u{202e}"]);
        item.entry.components = vec!["runtime\u{1b}".into(); MAX_CATEGORIES + 1];
        let mut flatpak = Fake(Ok((vec![item], vec![])));
        let result = collect_sources(&mut rpm, &mut flatpak);
        assert_eq!(result.apps[0].entry.name, "A");
        assert_eq!(result.apps[0].entry.summary, "summary");
        assert_eq!(result.apps[0].categories, ["Utility"]);
        assert_eq!(result.apps[0].entry.components, vec!["runtime"; MAX_CATEGORIES]);
        assert_eq!(result.failed_sources, ["RPM: broken"]);
    }
    #[test]
    fn cap_and_visible_truncation() {
        let mut rpm = Fake(Ok((vec![app(&"a".repeat(MAX_FIELD + 1), &[]); MAX_APPS + 1], vec![])));
        let mut flatpak = Fake(Ok((vec![], vec![])));
        let result = collect_sources(&mut rpm, &mut flatpak);
        assert_eq!(result.apps.len(), MAX_APPS);
        assert!(result.apps[0].entry.name.ends_with('…'));
        assert!(result.failed_sources[0].contains("truncated"));
    }
    #[test]
    fn grouping_is_sorted_unique_and_includes_other() {
        let groups = categories_from(&[app("Z", &["Art", "Art"]), app("A", &["Art", "Work"]), app("Z", &["Art"]), app("B", &[])]);
        assert_eq!(groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(), ["Art", "Other", "Work"]);
        assert_eq!(groups[0].apps, ["A", "Z"]);
        assert_eq!(groups[1].apps, ["B"]);
    }
    #[test]
    fn xml_entities_are_decoded() {
        assert_eq!(xml_text("Example &amp; More"), "Example & More");
    }
    #[test]
    fn demo_is_offline_and_deterministic() {
        let result = load_catalog(true);
        assert_eq!(result.apps.len(), 6);
        assert_eq!(categories_from(&result.apps).len(), 3);
        assert_eq!(result.failed_sources.len(), 1);
    }
}
