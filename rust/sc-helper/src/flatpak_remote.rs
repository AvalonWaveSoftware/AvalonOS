//! System Flatpak remote management with read-back and rollback.
#![allow(dead_code)]
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use crate::core::{CoreError, Runner, FLATPAK, write_config_atomic};

const RECORD: &str = "/var/lib/avalonos/software-center/flatpak-remotes";
const LIMIT: usize = 1024 * 1024;
fn invalid() -> CoreError { CoreError::Invalid("invalid Flatpak remote") }
fn name_ok(s: &str) -> bool { !s.is_empty() && s.len() <= 128 && s != "flathub" && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') && !s.starts_with('.') }
fn url_ok(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else { return false; };
    if s.len() > 8192 || !s.is_ascii() || s.bytes().any(|c| c <= 32 || c == 127 || c == b'\\' || c == b'#') { return false; }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('%') { return false; }
    let (host, port) = if let Some(a) = authority.strip_prefix('[') {
        let Some((host, tail)) = a.split_once(']') else { return false; };
        if host.parse::<std::net::Ipv6Addr>().is_err() { return false; }
        let port = if tail.is_empty() { None } else { match tail.strip_prefix(':') { Some(p) => Some(p), None => return false } };
        (host, port)
    } else {
        match authority.split_once(':') { Some((h,p)) => (h, Some(p)), None => (authority, None) }
    };
    if let Some(p) = port { if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || !matches!(p.parse::<u16>(), Ok(1..=65535)) { return false; } }
    if host.contains(':') { return true; }
    !host.is_empty() && host.len() <= 253 && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}
fn run<R: Runner>(r: &R, args: &[String]) -> Result<Vec<u8>, CoreError> {
    let out = r.run(FLATPAK, args, None, Duration::from_secs(30))?;
    if !out.status.success() { return Err(invalid()); } Ok(out.stdout)
}
fn list<R: Runner>(r: &R) -> Result<Vec<Vec<String>>, CoreError> {
    let data = run(r, &["remotes".into(), "--system".into(), "--columns=name,url,collection,filter,options".into()])?;
    let text = std::str::from_utf8(&data).map_err(|_| invalid())?;
    let mut rows = Vec::new();
    for line in text.lines() {
        let fields: Vec<String> = line.split('\t').map(|s| s.trim().to_owned()).collect();
        if fields.len() != 5 || fields[0].is_empty() { return Err(invalid()); }
        rows.push(fields);
    }
    Ok(rows)
}
fn read_file(path: &Path, private: bool) -> Result<Vec<u8>, CoreError> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != nix::unistd::geteuid().as_raw() || (private && m.mode() & 0o077 != 0) { return Err(invalid()); }
    let mut b = Vec::new(); f.take((LIMIT + 1) as u64).read_to_end(&mut b)?;
    if b.len() > LIMIT { return Err(invalid()); } Ok(b)
}
fn records(root: &Path) -> Result<Vec<String>, CoreError> {
    let p = root.join(RECORD.trim_start_matches('/'));
    let data = match read_file(&p, true) { Ok(v) => v, Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()), Err(e) => return Err(e) };
    let s = std::str::from_utf8(&data).map_err(|_| invalid())?;
    let mut names = Vec::new();
    for n in s.lines() { if !name_ok(n) || names.iter().any(|x| x == n) { return Err(invalid()); } names.push(n.to_owned()); }
    Ok(names)
}
fn directory(root: &Path) -> Result<PathBuf, CoreError> {
    let base = root.join("var/lib/avalonos");
    let dir = base.join("software-center");
    match fs::DirBuilder::new().mode(0o700).create(&dir) { Ok(()) => (), Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (), Err(e) => return Err(e.into()) }
    for p in [&base, &dir] {
        let m = fs::symlink_metadata(p)?;
        if !m.is_dir() || m.uid() != nix::unistd::geteuid().as_raw() || m.mode() & 0o022 != 0 { return Err(invalid()); }
    }
    if fs::metadata(&dir)?.mode() & 0o077 != 0 { return Err(invalid()); }
    Ok(dir)
}
fn save(root: &Path, names: &[String]) -> Result<(), CoreError> {
    let mut data = names.join("\n"); if !data.is_empty() { data.push('\n'); }
    write_config_atomic(root, Path::new(RECORD), data.as_bytes(), 0o600)?; Ok(())
}
fn config_verified(data: &[u8], name: &str, url: &str) -> bool {
    let Ok(s) = std::str::from_utf8(data) else { return false; };
    let section = format!("[remote \"{name}\"]"); let mut active = false; let mut seen = false;
    let mut u = None; let mut g = None; let mut summary = None;
    for line in s.lines() {
        let l = line.trim(); if l.starts_with('#') || l.starts_with(';') || l.is_empty() { continue; }
        if l.starts_with('[') { active = l == section; if active { if seen { return false; } seen = true; } continue; }
        if active { let Some((k,v)) = l.split_once('=') else { return false; }; let slot = match k.trim() { "url" => &mut u, "gpg-verify" => &mut g, "gpg-verify-summary" => &mut summary, _ => continue }; if slot.replace(v.trim()).is_some() { return false; } }
    }
    seen && u == Some(url) && g == Some("true") && summary == Some("true")
}
fn delete<R: Runner>(r: &R, name: &str) -> Result<(), CoreError> { run(r, &["remote-delete".into(), "--system".into(), "--force".into(), "--".into(), name.into()]).map(|_| ()) }
struct Temp(PathBuf);
impl Drop for Temp { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }
pub fn add_remote<R: Runner>(runner: &R, name: &str, url: &str, key_bytes: &[u8]) -> Result<(), CoreError> { add_at(Path::new("/"), runner, name, url, key_bytes) }
fn add_at<R: Runner>(root: &Path, runner: &R, name: &str, url: &str, key: &[u8]) -> Result<(), CoreError> {
    if !name_ok(name) || !url_ok(url) || key.is_empty() || key.len() > LIMIT { return Err(invalid()); }
    let dir = directory(root)?; let mut names = records(root)?;
    if names.iter().any(|n| n == name) || list(runner)?.iter().any(|row| row[0] == name) { return Err(invalid()); }
    let mut temp = None;
    for n in 0..1000u32 {
        let path = dir.join(format!(".flatpak-key-{}-{n}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path) {
            Ok(mut f) => { let guard = Temp(path); f.write_all(key)?; f.sync_all()?; temp = Some(guard); break; },
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue, Err(e) => return Err(e.into()),
        }
    }
    let temp = temp.ok_or_else(invalid)?;
    let file = temp.0.to_str().ok_or_else(invalid)?;
    let result = (|| -> Result<(), CoreError> {
        run(runner, &["remote-add".into(), "--system".into(), format!("--gpg-import={file}"), "--".into(), name.into(), url.into()])?;
        let rows = list(runner)?; let matches: Vec<_> = rows.iter().filter(|r| r[0] == name).collect();
        if matches.len() != 1 || matches[0][1] != url || matches[0][2] != "-" || matches[0][3] != "-" || !(matches[0][4].is_empty() || matches[0][4] == "-") { return Err(invalid()); }
        let repo = root.join("var/lib/flatpak/repo");
        if !config_verified(&read_file(&repo.join("config"), false)?, name, url) { return Err(invalid()); }
        let key_file = read_file(&repo.join(format!("{name}.trustedkeys.gpg")), false)?;
        if key_file.is_empty() { return Err(invalid()); }
        names.push(name.to_owned()); save(root, &names)?; Ok(())
    })();
    if let Err(e) = result { delete(runner, name)?; return Err(e); }
    Ok(())
}
pub fn remove_remote<R: Runner>(runner: &R, name: &str) -> Result<(), CoreError> { remove_at(Path::new("/"), runner, name) }
pub(crate) fn remove_at<R: Runner>(root: &Path, runner: &R, name: &str) -> Result<(), CoreError> {
    if !name_ok(name) { return Err(invalid()); } directory(root)?;
    let mut names = records(root)?; let pos = names.iter().position(|s| s == name).ok_or_else(invalid)?;
    delete(runner, name)?; names.remove(pos); save(root, &names)
}
fn decode(s: &str) -> Result<Vec<u8>, CoreError> {
    let b = s.as_bytes(); if b.is_empty() || b.len() % 4 != 0 || b.len() > LIMIT * 2 { return Err(invalid()); }
    let mut out = Vec::new();
    for (i, c) in b.chunks_exact(4).enumerate() {
        let val = |x: u8| -> Option<u8> { match x { b'A'..=b'Z' => Some(x-b'A'), b'a'..=b'z' => Some(x-b'a'+26), b'0'..=b'9' => Some(x-b'0'+52), b'+' => Some(62), b'/' => Some(63), _ => None } };
        let a = val(c[0]).ok_or_else(invalid)?; let d = val(c[1]).ok_or_else(invalid)?;
        let last = i == b.len()/4-1; let x = if c[2] == b'=' { 0 } else { val(c[2]).ok_or_else(invalid)? }; let y = if c[3] == b'=' { 0 } else { val(c[3]).ok_or_else(invalid)? };
        if (c[2] == b'=' && (c[3] != b'=' || d & 15 != 0)) || (c[3] == b'=' && c[2] != b'=' && x & 3 != 0) || (!last && (c[2] == b'=' || c[3] == b'=')) { return Err(invalid()); }
        out.push((a << 2) | (d >> 4)); if c[2] != b'=' { out.push((d << 4) | (x >> 2)); } if c[3] != b'=' { out.push((x << 6) | y); }
        if out.len() > LIMIT { return Err(invalid()); }
    }
    Ok(out)
}
pub fn parse_flatpakrepo(bytes: &[u8]) -> Result<(String, Vec<u8>), CoreError> {
    if bytes.len() > LIMIT * 2 { return Err(invalid()); }
    let s = std::str::from_utf8(bytes).map_err(|_| invalid())?; let mut section = false; let mut seen = false; let mut url = None; let mut key = None;
    for line in s.lines() {
        let l = line.trim(); if l.is_empty() || l.starts_with('#') || l.starts_with(';') { continue; }
        if l.starts_with('[') { section = l == "[Flatpak Repo]"; if section { if seen { return Err(invalid()); } seen = true; } continue; }
        if section { let (k,v) = l.split_once('=').ok_or_else(invalid)?; match k.trim() { "Url" => { if url.replace(v.trim()).is_some() { return Err(invalid()); } }, "GPGKey" => { if key.replace(v.trim()).is_some() { return Err(invalid()); } }, _ => () } }
    }
    let url = url.ok_or_else(invalid)?; if !url_ok(url) { return Err(invalid()); } let key = decode(key.ok_or_else(invalid)?)?; if key.is_empty() { return Err(invalid()); } Ok((url.to_owned(), key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Output;
    struct Fake { calls: RefCell<Vec<Vec<String>>> }
    impl Runner for Fake {
        fn run(&self, _: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
            self.calls.borrow_mut().push(args.to_vec());
            let output = if args[0] == "remotes" && self.calls.borrow().len() > 1 { "test\thttps://example.com\t-\t-\t\n" } else { "" };
            Ok(Output { status: std::process::ExitStatus::from_raw(0), stdout: output.as_bytes().to_vec(), stderr: vec![] })
        }
    }
    #[test] fn repo_parse() {
        assert_eq!(parse_flatpakrepo(b"[Flatpak Repo]\nUrl=https://example.com\nGPGKey=YWJjZA==\n").unwrap(), ("https://example.com".into(), b"abcd".to_vec()));
        for key in ["YQ=A", "YQ==AAAA", "YR==", "!!!!"] { assert!(parse_flatpakrepo(format!("[Flatpak Repo]\nUrl=https://example.com\nGPGKey={key}\n").as_bytes()).is_err()); }
        assert!(parse_flatpakrepo(b"[Flatpak Repo]\nUrl=http://example.com\nGPGKey=YQ==\n").is_err());
    }
    #[test] fn rollback_on_failed_readback() {
        let d = tempfile::tempdir().unwrap(); fs::create_dir_all(d.path().join("var/lib/avalonos")).unwrap();
        let f = Fake { calls: RefCell::new(vec![]) };
        assert!(add_at(d.path(), &f, "test", "https://example.com", b"key").is_err());
        assert_eq!(f.calls.borrow().last().unwrap()[0], "remote-delete");
        assert!(!d.path().join(RECORD.trim_start_matches('/')).exists());
        assert!(remove_at(d.path(), &f, "flathub").is_err());
    }
    #[test] fn config_requires_both_flags() {
        let c = b"[remote \"test\"]\nurl=https://example.com\ngpg-verify=true\ngpg-verify-summary=true\n";
        assert!(config_verified(c, "test", "https://example.com"));
        assert!(!config_verified(b"[remote \"test\"]\nurl=https://example.com\ngpg-verify=true\n", "test", "https://example.com"));
    }
}
