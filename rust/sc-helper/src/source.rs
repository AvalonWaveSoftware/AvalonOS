//! Source operations available to the privileged wrapper.
use crate::{core::Runner, flatpak_remote};

use crate::{core, fetch};
use std::{path::Path, time::Duration, fs::{self, OpenOptions, File}, os::unix::fs::DirBuilderExt, io::{Read, Write}, os::unix::fs::{MetadataExt, OpenOptionsExt}};

const FLATHUB_REPO: &str = "https://dl.flathub.org/repo/flathub.flatpakrepo";
const LIMIT: usize = 1024 * 1024;
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddRequest { name: String, flatpakrepo_url: Option<String>, url: Option<String>, key_url: Option<String>, preview_key_sha256: String }
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlathubRequest { preview_key_sha256: String }

fn digest_ok(s: &str) -> bool { s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) }
fn name_ok(s: &str) -> bool { !s.is_empty() && s.len() <= 128 && s != "flathub" && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) }
fn retrieve<R: Runner>(r: &R, url: &str, limit: usize) -> Result<Vec<u8>, &'static str> {
    fetch::fetch_https(r, url, limit, Duration::from_secs(30)).map_err(|_| "fetch-failed")
}
fn checked_key(bytes: &[u8], preview: &str) -> Result<(), &'static str> {
    if bytes.is_empty() || bytes.len() > LIMIT { return Err("invalid-input"); }
    if sha256(bytes) != preview.to_ascii_lowercase() { return Err("key-changed"); }
    Ok(())
}
pub fn add_remote<R: Runner>(root: &Path, runner: &R, req: AddRequest, uid: u32) -> Result<(), &'static str> {
    if !name_ok(&req.name) || !digest_ok(&req.preview_key_sha256) { return Err("invalid-input"); }
    let (url, key) = match (&req.flatpakrepo_url, &req.url, &req.key_url) {
        (Some(repo), None, None) => flatpak_remote::parse_flatpakrepo(&retrieve(runner, repo, LIMIT * 2)?).map_err(|_| "invalid-input")?,
        (None, Some(url), Some(key)) => (url.clone(), retrieve(runner, key, LIMIT)?),
        _ => return Err("invalid-input"),
    };
    checked_key(&key, &req.preview_key_sha256)?;
    flatpak_remote::add_remote(runner, &req.name, &url, &key).map_err(|_| "remote-add-failed")?;
    core::history_append(root, &serde_json::json!({"verb":"remote-add", "uid":uid, "result":"ok", "name":req.name})).map_err(|_| "history-failed")
}
fn run_flatpak<R: Runner>(runner: &R, args: &[String]) -> Result<Vec<u8>, &'static str> {
    let out = runner.run(core::FLATPAK, args, None, Duration::from_secs(30)).map_err(|_| "remote-add-failed")?;
    if !out.status.success() { return Err("remote-add-failed"); } Ok(out.stdout)
}
fn rows<R: Runner>(runner: &R) -> Result<Vec<Vec<String>>, &'static str> {
    let data = run_flatpak(runner, &["remotes".into(), "--system".into(), "--columns=name,url,collection,filter,options".into()])?;
    let text = std::str::from_utf8(&data).map_err(|_| "remote-add-failed")?;
    text.lines().map(|line| { let fields: Vec<String> = line.split('\t').map(|v| v.trim().to_owned()).collect(); if fields.len() != 5 || fields[0].is_empty() { Err("remote-add-failed") } else { Ok(fields) } }).collect()
}
fn read_verified(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path).map_err(|_| "remote-add-failed")?;
    let m = file.metadata().map_err(|_| "remote-add-failed")?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != nix::unistd::geteuid().as_raw() { return Err("remote-add-failed"); }
    let mut data = Vec::new(); file.take((LIMIT + 1) as u64).read_to_end(&mut data).map_err(|_| "remote-add-failed")?;
    if data.len() > LIMIT { return Err("remote-add-failed"); } Ok(data)
}
fn config_ok(data: &[u8], url: &str) -> bool {
    let Ok(s) = std::str::from_utf8(data) else { return false }; let mut active = false; let mut seen = false;
    let (mut u, mut g, mut summary) = (None, None, None);
    for line in s.lines() { let l = line.trim(); if l.is_empty() || l.starts_with('#') || l.starts_with(';') { continue; }
        if l.starts_with('[') { active = l == "[remote \"flathub\"]"; if active { if seen { return false; } seen = true; } continue; }
        if active { let Some((k,v)) = l.split_once('=') else { return false }; let slot = match k.trim() { "url" => &mut u, "gpg-verify" => &mut g, "gpg-verify-summary" => &mut summary, _ => continue }; if slot.replace(v.trim()).is_some() { return false; } }
    }
    seen && u == Some(url) && g == Some("true") && summary == Some("true")
}
struct Temp(std::path::PathBuf);
impl Drop for Temp { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }
fn install_flathub<R: Runner>(root: &Path, runner: &R, url: &str, key: &[u8]) -> Result<(), &'static str> {
    if rows(runner)?.iter().any(|r| r[0] == "flathub") { return Err("remote-exists"); }
    let dir = root.join("var/lib/avalonos/software-center");
    let base = fs::symlink_metadata(root.join("var/lib/avalonos")).map_err(|_| "remote-add-failed")?;
    if !base.is_dir() || base.uid() != nix::unistd::geteuid().as_raw() || base.mode() & 0o022 != 0 { return Err("remote-add-failed"); }
    match fs::DirBuilder::new().mode(0o700).create(&dir) { Ok(()) => (), Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (), Err(_) => return Err("remote-add-failed") }
    let meta = fs::symlink_metadata(&dir).map_err(|_| "remote-add-failed")?;
    if !meta.is_dir() || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o077 != 0 { return Err("remote-add-failed"); }
    let mut temp = None;
    for n in 0..1000u32 { let path = dir.join(format!(".flathub-key-{}-{n}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path) {
            Ok(mut f) => { let guard = Temp(path); f.write_all(key).and_then(|_| f.sync_all()).map_err(|_| "remote-add-failed")?; temp = Some(guard); break; },
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue, Err(_) => return Err("remote-add-failed"),
        }
    }
    let temp = temp.ok_or("remote-add-failed")?; let path = temp.0.to_str().ok_or("remote-add-failed")?;
    let result = (|| {
        run_flatpak(runner, &["remote-add".into(), "--system".into(), format!("--gpg-import={path}"), "--".into(), "flathub".into(), url.into()])?;
        let list = rows(runner)?; let found: Vec<_> = list.iter().filter(|r| r[0] == "flathub").collect();
        if found.len() != 1 || found[0][1] != url || found[0][2] != "-" || found[0][3] != "-" || !(found[0][4].is_empty() || found[0][4] == "-") { return Err("remote-add-failed"); }
        let repo = root.join("var/lib/flatpak/repo");
        if !config_ok(&read_verified(&repo.join("config"))?, url) || read_verified(&repo.join("flathub.trustedkeys.gpg"))?.is_empty() { return Err("remote-add-failed"); }
        Ok(())
    })();
    if let Err(e) = result { run_flatpak(runner, &["remote-delete".into(), "--system".into(), "--force".into(), "--".into(), "flathub".into()]).map_err(|_| "rollback-failed")?; return Err(e); }
    let tombstone = root.join("var/lib/avalonos/flathub-remote.removed");
    match fs::remove_file(tombstone) { Ok(()) => File::open(root.join("var/lib/avalonos")).and_then(|f| f.sync_all()).map_err(|_| "tombstone-failed")?, Err(e) if e.kind() == std::io::ErrorKind::NotFound => (), Err(_) => return Err("tombstone-failed") }
    Ok(())
}
pub fn flathub_readd<R: Runner>(root: &Path, runner: &R, req: FlathubRequest, uid: u32) -> Result<(), &'static str> {
    flathub_readd_from(root, runner, req, FLATHUB_REPO, uid)
}
fn flathub_readd_from<R: Runner>(root: &Path, runner: &R, req: FlathubRequest, repo_url: &str, uid: u32) -> Result<(), &'static str> {
    if !digest_ok(&req.preview_key_sha256) { return Err("invalid-input"); }
    if rows(runner)?.iter().any(|r| r[0] == "flathub") { return Err("remote-exists"); }
    let (url, key) = flatpak_remote::parse_flatpakrepo(&retrieve(runner, repo_url, LIMIT * 2)?).map_err(|_| "invalid-input")?;
    checked_key(&key, &req.preview_key_sha256)?;
    install_flathub(root, runner, &url, &key)?;
    core::history_append(root, &serde_json::json!({"verb":"flathub-readd", "uid":uid, "result":"ok", "name":"flathub"})).map_err(|_| "history-failed")
}

fn sha256(data: &[u8]) -> String {
    const K: [u32; 64] = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut h = [0x6a09e667u32,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut padded = data.to_vec(); padded.push(0x80);
    while padded.len() % 64 != 56 { padded.push(0); }
    padded.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, b) in chunk.chunks_exact(4).enumerate() { w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]); }
        for i in 16..64 { let a = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3); let b = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10); w[i] = w[i-16].wrapping_add(a).wrapping_add(w[i-7]).wrapping_add(b); }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut z] = h;
        for i in 0..64 { let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25); let t1 = z.wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(K[i]).wrapping_add(w[i]); let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22); let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c)); z=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2); }
        for (x, y) in h.iter_mut().zip([a,b,c,d,e,f,g,z]) { *x = x.wrapping_add(y); }
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}


#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveRequest { name: String }

pub fn remove_remote<R: Runner>(root: &Path, runner: &R, request: RemoveRequest, uid: u32) -> Result<(), &'static str> {
    flatpak_remote::remove_at(root, runner, &request.name).map_err(|_| "remote-remove-failed")?;
    core::history_append(root, &serde_json::json!({"verb":"remote-remove", "uid":uid, "result":"ok", "name":request.name})).map_err(|_| "history-failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::process::Output;
    use std::time::Duration;
    struct Fake(Cell<usize>);
    impl Runner for Fake {
        fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, crate::core::CoreError> {
            self.0.set(self.0.get() + 1);
            Err(crate::core::CoreError::Invalid("unexpected command"))
        }
    }
    #[test]
    fn remove_rejects_protected_and_invalid_names_before_running_commands() {
        let runner = Fake(Cell::new(0));
        for name in ["flathub", "../bad", ""] {
            assert!(remove_remote(Path::new("/"), &runner, RemoveRequest { name: name.into() }, 1000).is_err());
        }
        assert_eq!(runner.0.get(), 0);
        assert!(serde_json::from_str::<RemoveRequest>(r#"{"name":"test","extra":true}"#).is_err());
    }
    use std::{cell::RefCell, os::unix::process::ExitStatusExt};
    struct RemoteFake { calls: RefCell<Vec<Vec<String>>>, existing: bool, repo: bool }
    impl Runner for RemoteFake {
        fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, crate::core::CoreError> {
            self.calls.borrow_mut().push(args.to_vec());
            let data = if program == core::SETPRIV {
                if self.repo { b"[Flatpak Repo]\nUrl=https://example.com/repo\nGPGKey=YWJj\n".to_vec() } else { b"abc".to_vec() }
            } else if args.first().is_some_and(|a| a == "remotes") && (self.existing || self.calls.borrow().iter().any(|c| c.first().is_some_and(|x| x == "remote-add"))) {
                b"flathub\thttps://example.com/repo\t-\t-\t\n".to_vec()
            } else { vec![] };
            Ok(Output { status: std::process::ExitStatus::from_raw(0), stdout: data, stderr: if program == core::SETPRIV { b"HTTP/1.1 200 OK\r\n\r\n".to_vec() } else { vec![] } })
        }
    }
    fn remote_fake(existing: bool, repo: bool) -> RemoteFake { RemoteFake { calls: RefCell::new(vec![]), existing, repo } }
    fn setup() -> tempfile::TempDir { let d = tempfile::tempdir().unwrap(); fs::create_dir_all(d.path().join("var/lib/avalonos")).unwrap(); d }
    #[test] fn remote_remove_records_once_and_preserves_removal_on_history_failure() {
        use std::os::unix::fs::PermissionsExt;
        for fail in [false, true] {
            let d = setup(); let dir = d.path().join("var/lib/avalonos/software-center");
            fs::create_dir(&dir).unwrap(); fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let records = dir.join("flatpak-remotes"); fs::write(&records, "test\n").unwrap();
            fs::set_permissions(&records, fs::Permissions::from_mode(0o600)).unwrap();
            if fail { fs::create_dir(dir.join("history.jsonl")).unwrap(); }
            let f = remote_fake(false, false);
            let result = remove_remote(d.path(), &f, RemoveRequest { name: "test".into() }, 42);
            assert_eq!(result, if fail { Err("history-failed") } else { Ok(()) });
            assert_eq!(fs::read_to_string(records).unwrap(), "");
            assert_eq!(f.calls.borrow().iter().filter(|a| a[0] == "remote-delete").count(), 1);
            if !fail {
                let history = fs::read_to_string(dir.join("history.jsonl")).unwrap();
                let entries: Vec<serde_json::Value> = history.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
                assert_eq!(entries.len(), 1); assert_eq!(entries[0]["verb"], "remote-remove");
                assert_eq!(entries[0]["uid"], 42); assert_eq!(entries[0]["result"], "ok");
            }
        }
    }
    #[test] fn remote_add_checks_both_forms_and_preview() {
        let d = setup();
        for repo in [false, true] {
            let f = remote_fake(false, repo);
            let r = AddRequest { name: "test".into(), flatpakrepo_url: repo.then(|| "https://8.8.8.8/repo".into()), url: (!repo).then(|| "https://example.com/repo".into()), key_url: (!repo).then(|| "https://8.8.8.8/key".into()), preview_key_sha256: "0".repeat(64) };
            assert_eq!(add_remote(d.path(), &f, r, 1000), Err("key-changed"));
            assert_eq!(f.calls.borrow().len(), 1);
        }
        assert!(serde_json::from_str::<AddRequest>(r#"{"name":"x","preview_key_sha256":"a","extra":1}"#).is_err());
    }
    #[test] fn flathub_existing_changed_and_success() {
        let d = setup(); let repo = "https://8.8.8.8/repo";
        let req = || FlathubRequest { preview_key_sha256: sha256(b"abc") };
        let f = remote_fake(true, true); assert_eq!(flathub_readd_from(d.path(), &f, req(), repo, 1000), Err("remote-exists")); assert_eq!(f.calls.borrow().len(), 1);
        let f = remote_fake(false, true); assert_eq!(flathub_readd_from(d.path(), &f, FlathubRequest { preview_key_sha256: "0".repeat(64) }, repo, 1000), Err("key-changed"));
        assert!(!f.calls.borrow().iter().any(|a| a[0] == "remote-add"));
        fs::create_dir_all(d.path().join("var/lib/flatpak/repo")).unwrap();
        fs::write(d.path().join("var/lib/flatpak/repo/config"), b"[remote \"flathub\"]\nurl=https://example.com/repo\ngpg-verify=true\ngpg-verify-summary=true\n").unwrap();
        fs::write(d.path().join("var/lib/flatpak/repo/flathub.trustedkeys.gpg"), b"key").unwrap();
        fs::write(d.path().join("var/lib/avalonos/flathub-remote.removed"), b"").unwrap();
        let f = remote_fake(false, true); assert_eq!(flathub_readd_from(d.path(), &f, req(), repo, 1000), Ok(()));
        assert!(!d.path().join("var/lib/avalonos/flathub-remote.removed").exists());
        assert!(fs::read_to_string(d.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap().contains("flathub-readd"));
        fs::remove_file(d.path().join("var/lib/flatpak/repo/config")).unwrap();
        let f = remote_fake(false, true); assert_eq!(flathub_readd_from(d.path(), &f, req(), repo, 1000), Err("remote-add-failed"));
        assert!(f.calls.borrow().iter().any(|a| a[0] == "remote-delete"));
    }

}
