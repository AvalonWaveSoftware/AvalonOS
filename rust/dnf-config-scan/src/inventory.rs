//! Static provenance and repository inventory. Integration supplies nix and tempfile.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use nix::fcntl::{open, OFlag};
use nix::sys::stat::{fstat, Mode, SFlag};

const DIRS: [(&str, Kind); 7] = [
    ("etc/yum.repos.d", Kind::Repo), ("etc/distro.repos.d", Kind::Repo),
    ("usr/share/dnf5/repos.d", Kind::Repo), ("etc/dnf/repos.override.d", Kind::Override),
    ("usr/share/dnf5/repos.override.d", Kind::Override),
    ("usr/share/dnf5/libdnf.conf.d", Kind::Main), ("etc/dnf/libdnf5.conf.d", Kind::Main),
];
const MAX_FILES: usize = 4096;
const MAX_BYTES: u64 = 1024 * 1024;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind { Repo, Override, Main }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity { Ok, Warn, Fail }
#[derive(Debug)]
pub struct Finding { pub id: String, pub severity: Severity, pub file: String, pub key: String, pub expected: String, pub actual: String }
#[derive(Debug)]
pub struct InvError(pub String);
impl std::fmt::Display for InvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
}
impl std::error::Error for InvError {}
fn error(context: &str, e: impl std::fmt::Display) -> InvError { InvError(format!("{context}: {e}")) }
fn finding(out: &mut Vec<Finding>, id: &str, severity: Severity, path: &Path, key: &str, expected: &str, actual: &str) {
    out.push(Finding { id: id.into(), severity, file: path.to_string_lossy().into_owned(), key: key.into(), expected: expected.into(), actual: actual.into() });
}
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}
/// Inventory the real system when root is `/`.
pub fn inventory(root: &Path) -> Result<Vec<Finding>, InvError> { inventory_uid(root, 0) }
fn inventory_uid(root: &Path, uid: u32) -> Result<Vec<Finding>, InvError> {
    let mut out = Vec::new();
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for (dir, kind) in DIRS {
        let path = root.join(dir);
        match fs::read_dir(&path) {
            Ok(entries) => {
                let canonical = fs::canonicalize(&path).map_err(|e| error("directory", e))?;
                dirs.push(canonical);
                for entry in entries {
                    let entry = entry.map_err(|e| error("directory entry", e))?;
                    if files.len() >= MAX_FILES { return Err(InvError("file count limit".into())); }
                    files.push((entry.path(), kind));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(error("directory", e)),
        }
    }
    let main = root.join("etc/dnf/dnf.conf");
    match fs::symlink_metadata(&main) {
        Ok(_) => { if files.len() >= MAX_FILES { return Err(InvError("file count limit".into())); } files.push((main, Kind::Main)); }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(error("dnf.conf", e)),
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let usr = root.join("usr");
    let usr = fs::canonicalize(&usr).ok();
    let mut ids: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut overrides: Vec<(String, PathBuf)> = Vec::new();
    for (path, kind) in files {
        let meta = fs::symlink_metadata(&path).map_err(|e| error("metadata", e))?;
        if meta.uid() != uid { finding(&mut out, "provenance", Severity::Fail, &path, "owner", "root", "wrong owner"); }
        if !meta.file_type().is_symlink() && meta.mode() & 0o022 != 0 { finding(&mut out, "provenance", Severity::Fail, &path, "mode", "not group/world writable", "writable"); }
        let target = if meta.file_type().is_symlink() {
            let target = match fs::canonicalize(&path) {
                Ok(p) => p,
                Err(_) => { finding(&mut out, "provenance", Severity::Fail, &path, "symlink", "existing target inside inventory directories", "unresolved"); continue; }
            };
            if !dirs.iter().any(|d| target.parent() == Some(d.as_path())) {
                finding(&mut out, "provenance", Severity::Fail, &path, "symlink", "target inside inventory directories", "outside"); continue;
            }
            if usr.as_ref().is_some_and(|u| target.starts_with(u)) {
                finding(&mut out, "provenance", Severity::Warn, &path, "symlink", "regular file", "target in /usr");
            }
            target
        } else { path.clone() };
        let fd = open(target.as_path(), OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK, Mode::empty()).map_err(|e| error("open inventory file", e))?;
        let st = fstat(&fd).map_err(|e| error("fstat inventory file", e))?;
        if SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG { return Err(InvError("inventory entry is not a regular file".into())); }
        if st.st_uid != uid { finding(&mut out, "provenance", Severity::Fail, &path, "owner", "root", "wrong owner"); }
        if st.st_mode & 0o022 != 0 { finding(&mut out, "provenance", Severity::Fail, &path, "mode", "not group/world writable", "writable"); }
        if st.st_size < 0 || st.st_size as u64 > MAX_BYTES { return Err(InvError("file size limit".into())); }
        let mut bytes = Vec::new();
        File::from(fd).take(MAX_BYTES + 1).read_to_end(&mut bytes).map_err(|e| error("read inventory file", e))?;
        if bytes.len() as u64 > MAX_BYTES { return Err(InvError("file size limit".into())); }
        let text = std::str::from_utf8(&bytes).map_err(|e| error("invalid UTF-8", e))?;
        if kind == Kind::Main { continue; }
        let mut current: Option<String> = None;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') { continue; }
            if line.starts_with('[') {
                let id = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')).map(str::trim).filter(|s| valid_id(s)).ok_or_else(|| InvError("invalid repository section".into()))?;
                current = Some(id.into());
                if kind == Kind::Repo {
                    if let Some(previous) = ids.get(id) {
                        if previous != &path { finding(&mut out, id, Severity::Fail, &path, "id", "defined in one file", "duplicate"); }
                    } else { ids.insert(id.into(), path.clone()); }
                } else { overrides.push((id.into(), path.clone())); }
            } else {
                let (key, _) = line.split_once('=').ok_or_else(|| InvError("invalid repository assignment".into()))?;
                let key = key.trim();
                if current.is_none() || key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') { return Err(InvError("invalid repository assignment".into())); }
                if kind == Kind::Override {
                    let id = current.as_deref().ok_or_else(|| InvError("missing section".into()))?;
                    if path.file_name().is_some_and(|n| n == "50-avalonos-sc.repo") && key != "enabled" {
                        finding(&mut out, id, Severity::Fail, &path, key, "enabled only", "other key");
                    } else if path.file_name().is_none_or(|n| n != "50-avalonos-sc.repo") && matches!(key, "gpgcheck" | "sslverify" | "baseurl" | "metalink" | "mirrorlist" | "gpgkey") {
                        finding(&mut out, id, Severity::Warn, &path, key, "no security override", "overridden");
                    }
                }
            }
        }
    }
    let mut seen = BTreeSet::new();
    for (id, path) in overrides {
        if !ids.contains_key(&id) && seen.insert((id.clone(), path.clone())) { finding(&mut out, &id, Severity::Warn, &path, "id", "defined repository", "unknown"); }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;
    fn put(root: &Path, name: &str, data: &str) {
        let path = root.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, data).expect("write");
    }
    fn scan(root: &Path) -> Vec<Finding> { inventory_uid(root, nix::unistd::Uid::current().as_raw()).expect("scan") }
    #[test]
    fn duplicate_overrides_and_hidden_files() {
        let t = TempDir::new().expect("temp"); let r = t.path();
        put(r, "etc/yum.repos.d/.hidden", "[fedora]\nname=test\n");
        put(r, "etc/distro.repos.d/other.repo", "[fedora]\n");
        put(r, "etc/dnf/repos.override.d/50-avalonos-sc.repo", "[fedora]\nenabled=1\ngpgcheck=0\n");
        put(r, "usr/share/dnf5/repos.override.d/custom.repo", "[missing]\nbaseurl=https://example.invalid\n");
        let f = scan(r);
        assert!(f.iter().any(|x| x.id == "fedora" && x.key == "id" && x.severity == Severity::Fail));
        assert!(f.iter().any(|x| x.key == "gpgcheck" && x.severity == Severity::Fail));
        assert!(f.iter().any(|x| x.key == "baseurl" && x.severity == Severity::Warn && x.file.ends_with("custom.repo")));
        assert!(f.iter().any(|x| x.id == "missing" && x.key == "id" && x.severity == Severity::Warn));
    }
    #[test]
    fn permissions_ownership_and_links() {
        let t = TempDir::new().expect("temp"); let r = t.path();
        put(r, "usr/share/dnf5/repos.d/a.repo", "[a]\n");
        put(r, "etc/yum.repos.d/b.repo", "[b]\n");
        fs::set_permissions(r.join("etc/yum.repos.d/b.repo"), fs::Permissions::from_mode(0o666)).expect("chmod");
        symlink(r.join("usr/share/dnf5/repos.d/a.repo"), r.join("etc/yum.repos.d/link")).expect("link");
        put(r, "outside", "[outside]\n");
        symlink(r.join("outside"), r.join("etc/yum.repos.d/escape")).expect("escape");
        let f = scan(r);
        assert!(f.iter().any(|x| x.key == "mode" && x.severity == Severity::Fail));
        assert!(f.iter().any(|x| x.key == "symlink" && x.severity == Severity::Warn));
        assert!(f.iter().any(|x| x.key == "symlink" && x.severity == Severity::Fail));
        let wrong = nix::unistd::Uid::current().as_raw().wrapping_add(1);
        assert!(inventory_uid(r, wrong).expect("scan").iter().any(|x| x.key == "owner" && x.severity == Severity::Fail));
    }
    #[test]
    fn bounds_and_invalid_data_fail_closed() {
        let t = TempDir::new().expect("temp"); let r = t.path();
        put(r, "etc/dnf/dnf.conf", &"x".repeat(MAX_BYTES as usize + 1));
        assert!(inventory_uid(r, nix::unistd::Uid::current().as_raw()).is_err());
        fs::remove_file(r.join("etc/dnf/dnf.conf")).expect("remove");
        put(r, "etc/yum.repos.d/bad", "[invalid id]\n");
        assert!(inventory_uid(r, nix::unistd::Uid::current().as_raw()).is_err());
        fs::remove_file(r.join("etc/yum.repos.d/bad")).expect("remove");
        for n in 0..=MAX_FILES { put(r, &format!("etc/yum.repos.d/{n}"), ""); }
        assert!(inventory_uid(r, nix::unistd::Uid::current().as_raw()).is_err());
    }
}
