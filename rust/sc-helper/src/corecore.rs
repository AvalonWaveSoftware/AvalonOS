//! Changes to the enabled state of the three protected RPM sources.
use crate::core::{self, CoreError, Runner};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

const OVERRIDE: &str = "/etc/dnf/repos.override.d/50-avalonos-sc.repo";

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Off { id: String, confirm: String }
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct On { id: String }

fn valid_id(id: &str) -> bool { matches!(id, "fedora" | "updates" | "avalonos") }
fn managed_id(id: &str) -> bool {
    let Some(slug) = id.strip_prefix("avalonos-sc-") else { return false };
    !slug.is_empty() && slug.len() <= 40 && (slug.as_bytes()[0].is_ascii_lowercase() || slug.as_bytes()[0].is_ascii_digit())
        && slug.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

// Only accept the format this helper owns; do not silently discard foreign keys.
fn parse(input: &str) -> Result<BTreeMap<String, bool>, CoreError> {
    let mut map = BTreeMap::new();
    let mut section: Option<String> = None;
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        if let Some(id) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if section.is_some() || !(valid_id(id) || managed_id(id)) || map.contains_key(id) {
                return Err(CoreError::Invalid("invalid override section"));
            }
            section = Some(id.to_owned());
        } else {
            let Some(id) = section.take() else { return Err(CoreError::Invalid("invalid override")); };
            let value = match line { "enabled=0" => false, "enabled=1" => true, _ => return Err(CoreError::Invalid("invalid override key")) };
            map.insert(id, value);
        }
    }
    if section.is_some() { return Err(CoreError::Invalid("incomplete override")); }
    Ok(map)
}
fn read_override(root: &Path) -> Result<BTreeMap<String, bool>, CoreError> {
    let path = root.join(OVERRIDE.trim_start_matches('/'));
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path) {
        Ok(f) => f, Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()), Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(CoreError::Invalid("unsafe override"));
    }
    let mut data = Vec::new();
    file.take(65537).read_to_end(&mut data)?;
    if data.len() > 65536 { return Err(CoreError::Invalid("override too large")); }
    parse(std::str::from_utf8(&data).map_err(|_| CoreError::Invalid("invalid override encoding"))?)
}
fn render(map: &BTreeMap<String, bool>) -> String {
    map.iter().map(|(id, on)| format!("[{id}]\nenabled={}\n", u8::from(*on))).collect()
}
struct RunnerRef<'a>(&'a dyn Runner);
impl Runner for RunnerRef<'_> {
    fn run(&self, p: &'static str, a: &[String], i: Option<&[u8]>, t: Duration) -> Result<std::process::Output, CoreError> { self.0.run(p, a, i, t) }
}
pub fn change(root: &Path, runner: &dyn Runner, verb: &str, input: &[u8], uid: u32) -> Result<(), CoreError> {
    let (id, off) = match verb {
        "core-off" => { let r: Off = serde_json::from_slice(input)?; if r.confirm != "TURN OFF" { return Err(CoreError::Invalid("confirmation")); } (r.id, true) },
        "core-on" => { let r: On = serde_json::from_slice(input)?; (r.id, false) },
        _ => return Err(CoreError::Invalid("unknown verb")),
    };
    if !valid_id(&id) { return Err(CoreError::Invalid("invalid id")); }
    let mut map = read_override(root)?;
    if off { map.insert(id.clone(), false); } else { map.remove(&id); }
    // The override directory is normally provided by dnf5. Create only its final component.
    let dir = root.join("etc/dnf/repos.override.d");
    match fs::create_dir(&dir) { Ok(()) => (), Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (), Err(e) => return Err(e.into()) }
    let meta = fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o022 != 0 { return Err(CoreError::Invalid("unsafe override directory")); }
    core::write_then_scan(root, &RunnerRef(runner), Path::new(OVERRIDE), render(&map).as_bytes())?;
    core::history_append(root, &serde_json::json!({"verb":verb,"id":id,"uid":uid,"result":"ok"})).map_err(|_| CoreError::HistoryFailed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake;
    impl Runner for Fake {
        fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, CoreError> {
            use std::os::unix::process::ExitStatusExt;
            Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
        }
    }
    #[test] fn confirmation_is_exact_and_ids_are_limited() {
        let root = tempfile::tempdir().unwrap();
        for bad in ["turn off", "TURN OFF ", " TURN OFF"] {
            let input = serde_json::json!({"id":"fedora", "confirm":bad}).to_string();
            assert!(matches!(change(root.path(), &Fake, "core-off", input.as_bytes(), 1000), Err(CoreError::Invalid(_))));
        }
        assert!(valid_id("updates")); assert!(!valid_id("rpmfusion"));
    }
    #[test] fn off_then_on_preserves_other_overrides() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("etc/dnf/repos.override.d")).unwrap();
        fs::create_dir_all(root.path().join("var/lib/avalonos")).unwrap();
        let path = root.path().join(OVERRIDE.trim_start_matches('/'));
        fs::write(&path, "[avalonos-sc-test]\nenabled=1\n").unwrap();
        change(root.path(), &Fake, "core-off", br#"{"id":"fedora","confirm":"TURN OFF"}"#, 1000).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "[avalonos-sc-test]\nenabled=1\n[fedora]\nenabled=0\n");
        change(root.path(), &Fake, "core-on", br#"{"id":"fedora"}"#, 1000).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "[avalonos-sc-test]\nenabled=1\n");
    }
    struct RejectScan;
    impl Runner for RejectScan {
        fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, CoreError> {
            use std::os::unix::process::ExitStatusExt;
            Ok(std::process::Output { status: std::process::ExitStatus::from_raw(2 << 8), stdout: b"rejected".to_vec(), stderr: vec![] })
        }
    }
    #[test] fn failed_scan_restores_override_and_does_not_record_success() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("etc/dnf/repos.override.d")).unwrap();
        fs::create_dir_all(root.path().join("var/lib/avalonos")).unwrap();
        let path = root.path().join(OVERRIDE.trim_start_matches('/'));
        let original = "[avalonos-sc-test]\nenabled=1\n";
        fs::write(&path, original).unwrap();
        assert!(matches!(change(root.path(), &RejectScan, "core-off", br#"{"id":"fedora","confirm":"TURN OFF"}"#, 1000), Err(CoreError::ScanFailed(_))));
        assert_eq!(fs::read_to_string(path).unwrap(), original);
        assert!(!root.path().join("var/lib/avalonos/software-center/history.jsonl").exists());
    }
    #[test] fn rejects_unknown_fields_and_foreign_override_sections() {
        let root = tempfile::tempdir().unwrap();
        assert!(matches!(change(root.path(), &Fake, "core-on", br#"{"id":"fedora","extra":true}"#, 1000), Err(CoreError::Json(_))));
        assert!(parse("[foreign]\nenabled=0\n").is_err());
        assert!(parse("[fedora]\nenabled=0\n[fedora]\nenabled=1\n").is_err());
    }
    #[test] fn override_round_trip_and_rejects_extra_keys() {
        let map = parse("[fedora]\nenabled=0\n[avalonos-sc-test]\nenabled=1\n").unwrap();
        assert_eq!(parse(&render(&map)).unwrap(), map);
        assert!(parse("[fedora]\nenabled=0\ngpgcheck=0\n").is_err());
    }
}
