//! Management of Software Center owned RPM sources.
use crate::core::{self, CoreError, Runner};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const OVERRIDE: &str = "/etc/dnf/repos.override.d/50-avalonos-sc.repo";
const HISTORY: &str = "var/lib/avalonos/software-center/history.jsonl";
const LIMIT: u64 = 16384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request { id: Option<String>, name: Option<String>, url: Option<String> }
#[derive(Clone, Serialize, Deserialize, PartialEq)]
struct Snapshot { repo: Option<String>, overrides: Option<String>, key: Option<String> }
fn valid_id(id: &str) -> bool {
    id.strip_prefix("avalonos-sc-").is_some_and(|s| !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}
fn path(root: &Path, absolute: &str) -> PathBuf { root.join(absolute.trim_start_matches('/')) }
fn read_bounded(root: &Path, name: &str, limit: u64) -> Result<Option<String>, CoreError> {
    let f = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path(root, name)) {
        Ok(f) => f, Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None), Err(e) => return Err(e.into()),
    };
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != nix::unistd::geteuid().as_raw() || m.mode() & 0o022 != 0 { return Err(CoreError::Invalid("unsafe file")); }
    let mut bytes = Vec::new(); f.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit { return Err(CoreError::Invalid("file too large")); }
    Ok(Some(String::from_utf8(bytes).map_err(|_| CoreError::Invalid("invalid encoding"))?))
}
fn read(root: &Path, name: &str) -> Result<Option<String>, CoreError> { read_bounded(root, name, LIMIT) }
fn names(id: &str) -> (String, String) {
    (format!("/etc/yum.repos.d/{id}.repo"), format!("/etc/pki/rpm-gpg/RPM-GPG-KEY-{id}"))
}
fn snapshot(root: &Path, id: &str) -> Result<Snapshot, CoreError> {
    let (repo, key) = names(id);
    Ok(Snapshot { repo: read(root, &repo)?, overrides: read(root, OVERRIDE)?, key: read(root, &key)? })
}
fn parse_override(text: &str) -> Result<BTreeMap<String, bool>, CoreError> {
    let mut out = BTreeMap::new(); let mut section: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') { continue; }
        if let Some(id) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if section.is_some() || !(valid_id(id) || matches!(id, "fedora" | "updates" | "avalonos")) || out.contains_key(id) { return Err(CoreError::Invalid("invalid override")); }
            section = Some(id.to_owned());
        } else {
            let id = section.take().ok_or(CoreError::Invalid("invalid override"))?;
            let value = match line { "enabled=0" => false, "enabled=1" => true, _ => return Err(CoreError::Invalid("invalid override")) };
            out.insert(id, value);
        }
    }
    if section.is_some() { return Err(CoreError::Invalid("incomplete override")); } Ok(out)
}
fn render(map: &BTreeMap<String, bool>) -> String { map.iter().map(|(k,v)| format!("[{k}]\nenabled={}\n", u8::from(*v))).collect() }
fn edit(text: &str, name: Option<&str>, url: Option<&str>) -> Result<String, CoreError> {
    if name.is_none() && url.is_none() { return Err(CoreError::Invalid("nothing to edit")); }
    if let Some(n) = name { if n.is_empty() || n.len() > 256 || n.chars().any(char::is_control) { return Err(CoreError::Invalid("invalid name")); } }
    if let Some(u) = url {
        let host = u.strip_prefix("https://").and_then(|s| s.split('/').next()).unwrap_or("");
        if u.len() > 2048 || host.is_empty() || u.bytes().any(|b| b <= 32 || b >= 127 || matches!(b, b'@' | b'\\' | b'#')) { return Err(CoreError::Invalid("invalid url")); }
    }
    let mut result = String::new(); let mut found_name = false; let mut found_url = false;
    for line in text.split_inclusive('\n') {
        let raw = line.trim_end_matches(['\n', '\r']);
        let key = raw.split_once('=').map(|(k,_)| k.trim());
        match key {
            Some("name") if name.is_some() => { if found_name { return Err(CoreError::Invalid("duplicate name")); } found_name = true; result.push_str(&format!("name={}\n", name.unwrap_or_default())); },
            Some("baseurl") if url.is_some() => { if found_url { return Err(CoreError::Invalid("duplicate baseurl")); } found_url = true; result.push_str(&format!("baseurl={}\n", url.unwrap_or_default())); },
            _ => result.push_str(line),
        }
    }
    if (name.is_some() && !found_name) || (url.is_some() && !found_url) { return Err(CoreError::Invalid("missing editable key")); } Ok(result)
}
// A removal is scanned as an empty file before unlinking; restore writes are scanned too.
fn apply<R: Runner>(root: &Path, runner: &R, name: &str, value: &Option<String>) -> Result<(), CoreError> {
    match value {
        Some(data) => core::write_then_scan(root, runner, Path::new(name), data.as_bytes()),
        None => {
            if read(root, name)?.is_some() {
                core::write_then_scan(root, runner, Path::new(name), b"")?;
                fs::remove_file(path(root, name))?;
                File::open(path(root, name).parent().ok_or(CoreError::Invalid("parent"))?)?.sync_all()?;
            }
            Ok(())
        }
    }
}
fn shared_key(root: &Path, id: &str, key: &str) -> Result<bool, CoreError> {
    let dir = path(root, "/etc/yum.repos.d");
    for entry in fs::read_dir(dir)? {
        let entry = entry?; let name = entry.file_name(); let Some(name) = name.to_str() else { return Err(CoreError::Invalid("invalid filename")); };
        let Some(other) = name.strip_suffix(".repo") else { continue }; if other == id || !valid_id(other) { continue; }
        let file = format!("/etc/yum.repos.d/{name}");
        if read(root, &file)?.is_some_and(|s| s.contains(key)) { return Ok(true); }
    } Ok(false)
}
fn restore<R: Runner>(root: &Path, runner: &R, id: &str, from: &Snapshot, to: &Snapshot) -> Result<(), CoreError> {
    let (repo, key) = names(id);
    // Restore the key before a repo which may refer to it, and remove it last.
    if from.key != to.key && to.key.is_some() { apply(root, runner, &key, &to.key)?; }
    if from.repo != to.repo { apply(root, runner, &repo, &to.repo)?; }
    if from.overrides != to.overrides { apply(root, runner, OVERRIDE, &to.overrides)?; }
    if from.key != to.key && to.key.is_none() { apply(root, runner, &key, &to.key)?; }
    Ok(())
}
pub fn dispatch<R: Runner>(root: &Path, runner: &R, verb: &str, request: Request, uid: u32) -> Result<(), CoreError> {
    if verb == "repo-undo" {
        if request.id.is_some() || request.name.is_some() || request.url.is_some() { return Err(CoreError::Invalid("invalid undo request")); }
        let history = read_bounded(root, HISTORY, 8 * 1024 * 1024)?.ok_or(CoreError::Invalid("no history"))?;
        let entry = history.lines().rev().filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok()).find(|v| matches!(v.get("verb").and_then(|x| x.as_str()), Some("repo-edit" | "repo-enable" | "repo-disable" | "repo-remove" | "repo-undo"))).ok_or(CoreError::Invalid("no history"))?;
        if entry["verb"] == "repo-undo" { return Err(CoreError::Invalid("already undone")); }
        let id = entry["id"].as_str().filter(|id| valid_id(id)).ok_or(CoreError::Invalid("invalid history"))?;
        let before: Snapshot = serde_json::from_value(entry["before"].clone())?; let after: Snapshot = serde_json::from_value(entry["after"].clone())?;
        if snapshot(root, id)? != after { return Err(CoreError::Invalid("source changed since operation")); }
        if let Err(error) = restore(root, runner, id, &after, &before) {
            let current = snapshot(root, id)?; restore(root, runner, id, &current, &after)?; return Err(error);
        }
        core::history_append(root, &serde_json::json!({"verb":verb,"id":id,"uid":uid,"result":"ok"})).map_err(|_| CoreError::HistoryFailed)?;
        return Ok(());
    }
    let id = request.id.as_deref().filter(|id| valid_id(id)).ok_or(CoreError::Invalid("invalid id"))?;
    let before = snapshot(root, id)?; let repo = before.repo.as_deref().ok_or(CoreError::Invalid("missing repo"))?;
    let mut after = before.clone();
    match verb {
        "repo-edit" => after.repo = Some(edit(repo, request.name.as_deref(), request.url.as_deref())?),
        "repo-enable" | "repo-disable" | "repo-remove" => {
        let dir = path(root, "/etc/dnf/repos.override.d");
        match fs::create_dir(&dir) { Ok(()) => (), Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (), Err(e) => return Err(e.into()) }
        let meta = fs::symlink_metadata(&dir)?;
        if !meta.is_dir() || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o022 != 0 { return Err(CoreError::Invalid("unsafe override directory")); }
            if request.name.is_some() || request.url.is_some() { return Err(CoreError::Invalid("unexpected fields")); }
            let mut map = parse_override(before.overrides.as_deref().unwrap_or(""))?;
            if verb == "repo-remove" { map.remove(id); after.repo = None; let (_, key) = names(id); if !shared_key(root, id, &key)? { after.key = None; } }
            else { map.insert(id.to_owned(), verb == "repo-enable"); }
            after.overrides = Some(render(&map));
        },
        _ => return Err(CoreError::Invalid("unknown verb")),
    }
    let entry = serde_json::json!({"verb":verb,"id":id,"uid":uid,"result":"ok","before":before,"after":after});
    if serde_json::to_vec(&entry)?.len() >= 65536 { return Err(CoreError::Invalid("history too large")); }
    if let Err(error) = restore(root, runner, id, &before, &after) {
        let current = snapshot(root, id)?; restore(root, runner, id, &current, &before)?; return Err(error);
    }
    core::history_append(root, &entry).map_err(|_| CoreError::HistoryFailed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::time::Duration;
    struct Fake;
    impl Runner for Fake {
        fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, CoreError> {
            Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
        }
    }
    fn request(s: &str) -> Request { serde_json::from_str(s).unwrap() }
    fn setup() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for dir in ["etc/yum.repos.d", "etc/dnf/repos.override.d", "etc/pki/rpm-gpg", "var/lib/avalonos"] { fs::create_dir_all(d.path().join(dir)).unwrap(); }
        fs::write(d.path().join("etc/yum.repos.d/avalonos-sc-test.repo"), "[avalonos-sc-test]\nname=Old\nbaseurl=https://old.example/\nrepo_gpgcheck=1\n").unwrap();
        fs::write(d.path().join("etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-sc-test"), "key").unwrap(); d
    }
    #[test] fn edit_and_undo() {
        let d = setup(); let root = d.path();
        dispatch(root, &Fake, "repo-edit", request(r#"{"id":"avalonos-sc-test","name":"New","url":"https://new.example/"}"#), 1).unwrap();
        let text = read(root, &names("avalonos-sc-test").0).unwrap().unwrap();
        assert!(text.contains("name=New\nbaseurl=https://new.example/\nrepo_gpgcheck=1\n"));
        dispatch(root, &Fake, "repo-undo", request("{}"), 1).unwrap();
        assert!(read(root, &names("avalonos-sc-test").0).unwrap().unwrap().contains("name=Old"));
        assert!(dispatch(root, &Fake, "repo-undo", request("{}"), 1).is_err());
    }
    #[test] fn toggles_and_remove() {
        let d = setup(); let root = d.path();
        fs::write(path(root, OVERRIDE), "[fedora]\nenabled=1\n").unwrap();
        for verb in ["repo-disable", "repo-enable"] {
            dispatch(root, &Fake, verb, request(r#"{"id":"avalonos-sc-test"}"#), 1).unwrap();
            let text = read(root, OVERRIDE).unwrap().unwrap();
            assert!(text.contains("[fedora]\nenabled=1\n"));
            assert!(text.contains(if verb == "repo-enable" { "[avalonos-sc-test]\nenabled=1\n" } else { "[avalonos-sc-test]\nenabled=0\n" }));
        }
        dispatch(root, &Fake, "repo-remove", request(r#"{"id":"avalonos-sc-test"}"#), 1).unwrap();
        assert!(read(root, &names("avalonos-sc-test").0).unwrap().is_none());
        assert!(read(root, &names("avalonos-sc-test").1).unwrap().is_none());
        dispatch(root, &Fake, "repo-undo", request("{}"), 1).unwrap();
        assert!(read(root, &names("avalonos-sc-test").0).unwrap().is_some());
        assert_eq!(read(root, &names("avalonos-sc-test").1).unwrap().as_deref(), Some("key"));
    }
    #[test] fn history_failure_keeps_completed_edit() {
        let d = setup(); let root = d.path();
        fs::write(root.join("var/lib/avalonos/software-center"), "block").unwrap();
        assert!(matches!(dispatch(root, &Fake, "repo-edit", request(r#"{"id":"avalonos-sc-test","name":"New"}"#), 7), Err(CoreError::HistoryFailed)));
        assert!(read(root, &names("avalonos-sc-test").0).unwrap().unwrap().contains("name=New"));
        fs::remove_file(root.join("var/lib/avalonos/software-center")).unwrap();
        dispatch(root, &Fake, "repo-edit", request(r#"{"id":"avalonos-sc-test","name":"Later"}"#), 7).unwrap();
        dispatch(root, &Fake, "repo-undo", request("{}"), 7).unwrap();
        let entries = fs::read_to_string(root.join(HISTORY)).unwrap(); assert_eq!(entries.lines().count(), 2);
    }
    #[test] fn refusals_and_shared_key() {
        let d = setup(); let root = d.path();
        for id in ["fedora", "avalonos-sc-../bad", "../avalonos-sc-test"] {
            let input = serde_json::json!({"id":id}).to_string();
            assert!(dispatch(root, &Fake, "repo-remove", request(&input), 1).is_err());
        }
        fs::write(root.join("etc/yum.repos.d/avalonos-sc-other.repo"), "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-sc-test\n").unwrap();
        dispatch(root, &Fake, "repo-remove", request(r#"{"id":"avalonos-sc-test"}"#), 1).unwrap();
        assert!(read(root, &names("avalonos-sc-test").1).unwrap().is_some());
        assert!(edit("name=x\nbaseurl=https://a\n", None, Some("http://bad")).is_err());
    }
}
