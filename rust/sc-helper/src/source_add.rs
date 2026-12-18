//! Add a repository after rechecking the key shown in the preview.
use crate::{core::{self, Runner}, fetch};
use std::{collections::BTreeSet, fs::{self, OpenOptions}, os::unix::fs::{OpenOptionsExt, PermissionsExt}, path::{Path, PathBuf}, time::Duration};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddRequest { name: String, baseurl: String, key_url: String, preview_key_sha256: String }

// Keep URLs out of both command option parsing and repository configuration syntax.
fn valid_url(s: &str) -> bool {
    // A comma joins a second URL (https://a/x,http://b/y). Reject it before any fetch.
    if s.len() > 8192 || !s.is_ascii() || s.bytes().any(|b| b <= 32 || b == 127 || matches!(b, b'\\' | b'?' | b'#' | b'$' | b',')) { return false; }
    let Some(rest) = s.strip_prefix("https://") else { return false };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('%') { return false; }
    let (host, port) = if let Some(tail) = authority.strip_prefix('[') {
        let Some((h, p)) = tail.split_once(']') else { return false };
        if h.parse::<std::net::Ipv6Addr>().is_err() { return false; }
        (h, p.strip_prefix(':').or_else(|| if p.is_empty() { Some("") } else { None }))
    } else {
        let (h, p) = authority.split_once(':').map_or((authority, Some("")), |(h,p)| (h, Some(p)));
        if h.len() > 253 || h.split('.').any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) { return false; }
        (h, p)
    };
    !host.is_empty() && port.is_some_and(|p| p.is_empty() && !authority.ends_with(':') || !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n > 0))
}
fn slug(name: &str) -> Option<String> {
    let mut s = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() { s.push(c); } else if !s.is_empty() && !s.ends_with('-') { s.push('-'); }
        if s.len() == 40 { break; }
    }
    let s = s.trim_end_matches('-').to_owned();
    if s.is_empty() { None } else { Some(s) }
}
fn rooted(root: &Path, path: &str) -> PathBuf { root.join(path.trim_start_matches('/')) }
fn reserve(path: &Path) -> Result<(), &'static str> {
    let f = OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path).map_err(|_| "collision")?;
    f.set_permissions(fs::Permissions::from_mode(0o644)).map_err(|_| "write-failed")?;
    f.sync_all().map_err(|_| "write-failed")
}
fn keys<R: Runner>(runner: &R) -> Result<BTreeSet<String>, &'static str> {
    let out = runner.run(core::RPM, &["-qa".into(), "--qf".into(), "%{NAME}-%{VERSION}-%{RELEASE}\\n".into(), "gpg-pubkey".into()], None, Duration::from_secs(30)).map_err(|_| "key-import-failed")?;
    if !out.status.success() { return Err("key-import-failed"); }
    let s = std::str::from_utf8(&out.stdout).map_err(|_| "key-import-failed")?;
    let mut result = BTreeSet::new();
    for line in s.lines() {
        if !line.starts_with("gpg-pubkey-") || !line.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-' || matches!(b, b'g' | b'p' | b'u' | b'k' | b'y')) { return Err("key-import-failed"); }
        result.insert(line.to_owned());
    }
    Ok(result)
}
fn cleanup<R: Runner>(root: &Path, runner: &R, key: &str, before: &BTreeSet<String>) -> Result<(), &'static str> {
    let after = keys(runner).map_err(|_| "rollback-failed")?;
    let added: Vec<String> = after.difference(before).cloned().collect();
    if !added.is_empty() {
        let mut args = vec!["-e".into(), "--".into()]; args.extend(added);
        let out = runner.run(core::RPM, &args, None, Duration::from_secs(30)).map_err(|_| "rollback-failed")?;
        if !out.status.success() { return Err("rollback-failed"); }
    }
    fs::remove_file(rooted(root, key)).map_err(|_| "rollback-failed")?;
    Ok(())
}
pub fn add<R: Runner>(root: &Path, runner: &R, req: AddRequest, uid: u32) -> Result<(), &'static str> {
    if !sc_helper::valid_source_name(&req.name) || !valid_url(&req.baseurl) || !valid_url(&req.key_url) || req.preview_key_sha256.len() != 64 || !req.preview_key_sha256.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("invalid-input"); }
    let slug = slug(&req.name).ok_or("invalid-input")?;
    let id = format!("avalonos-sc-{slug}");
    let key = format!("/etc/pki/rpm-gpg/RPM-GPG-KEY-{id}");
    let repo = format!("/etc/yum.repos.d/{id}.repo");
    // Reserve both names before network or keyring changes. The helper lock serializes peers.
    reserve(&rooted(root, &repo))?;
    if let Err(e) = reserve(&rooted(root, &key)) { let _ = fs::remove_file(rooted(root, &repo)); return Err(e); }
    let result = (|| {
        let bytes = fetch::fetch_https(runner, &req.key_url, 1024 * 1024, Duration::from_secs(30)).map_err(|_| "key-fetch-failed")?;
        if sha256(&bytes) != req.preview_key_sha256.to_ascii_lowercase() { return Err("key-changed"); }
        if !bytes.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----") { return Err("invalid-key"); }
        let sig = fetch::probe_repomd_sig(runner, &req.baseurl).map_err(|_| "probe-failed")?.is_some();
        core::write_config_atomic(root, Path::new(&key), &bytes, 0o644).map_err(|_| "write-failed")?;
        let before = keys(runner)?;
        let out = runner.run(core::RPMKEYS, &["--import".into(), rooted(root, &key).to_string_lossy().into_owned()], None, Duration::from_secs(30));
        if !matches!(out, Ok(ref o) if o.status.success()) {
            cleanup(root, runner, &key, &before)?; return Err("key-import-failed");
        }
        let text = format!("# managed by AvalonOS Software Center\n[{id}]\nname={}\nbaseurl={}\nenabled=1\ngpgcheck=1\nrepo_gpgcheck={}\nsslverify=1\ngpgkey=file://{key}\npriority=200\nskip_if_unavailable=0\nexcludepkgs=avalonos-*,kernel,kernel-*,glibc,glibc-*,systemd,systemd-*,sudo,openssl,openssl-*,polkit,polkit-*,pam,rpm,rpm-*,dnf,dnf5,dnf5-*,libdnf5,libdnf5-*,shim-*,grub2-*,selinux-policy,selinux-policy-*,flatpak,flatpak-*,greetd,bash,coreutils,filesystem,setup\n", req.name, req.baseurl, u8::from(sig));
        if core::write_then_scan(root, runner, Path::new(&repo), text.as_bytes()).is_err() {
            cleanup(root, runner, &key, &before)?; return Err("scan-failed");
        }
        core::history_append(root, &serde_json::json!({"verb":"repo-add", "uid":uid, "result":"ok", "id":id, "name":req.name})).map_err(|_| "history-failed")?;
        Ok(())
    })();
    if result.is_err() {
        // A successful scan followed by a history failure leaves the installed repository intact.
        if !matches!(result, Err("history-failed")) { let _ = fs::remove_file(rooted(root, &repo)); if !matches!(result, Err("rollback-failed")) { let _ = fs::remove_file(rooted(root, &key)); } }
    }
    result
}

// SHA-256, kept local because this job may not change the crate manifest.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, os::unix::process::ExitStatusExt, process::Output};
    const KEY: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\ntest\n";
    struct Fake { calls: RefCell<Vec<&'static str>>, args: RefCell<Vec<Vec<String>>>, scan_ok: bool }
    impl Runner for Fake {
        fn run(&self, prog: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, core::CoreError> {
            self.calls.borrow_mut().push(prog);
            self.args.borrow_mut().push(args.to_vec());
            let (status, stdout, stderr) = if prog == core::SETPRIV {
                if args.last().is_some_and(|s| s.ends_with(".asc")) { (0, vec![], b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec()) }
                else { (0, KEY.to_vec(), b"HTTP/1.1 200 OK\r\n\r\n".to_vec()) }
            } else if prog == core::SCAN && !self.scan_ok { (2, vec![], vec![]) } else if prog == core::RPM && args.first().is_some_and(|a| a == "-qa") && self.calls.borrow().contains(&core::RPMKEYS) && !self.scan_ok { (0, b"gpg-pubkey-12345678-abcdef01\n".to_vec(), vec![]) } else { (0, vec![], vec![]) };
            Ok(Output { status: std::process::ExitStatus::from_raw(status << 8), stdout, stderr })
        }
    }
    fn setup() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for p in ["etc/pki/rpm-gpg", "etc/yum.repos.d", "var/lib/avalonos"] { fs::create_dir_all(d.path().join(p)).unwrap(); }
        d
    }
    fn request() -> AddRequest { AddRequest { name: "Example Source".into(), baseurl: "https://8.8.8.8/repo".into(), key_url: "https://8.8.8.8/key".into(), preview_key_sha256: sha256(KEY) } }
    fn fake() -> Fake { Fake { calls: RefCell::new(vec![]), args: RefCell::new(vec![]), scan_ok: true } }
    #[test] fn digest_vectors() {
        assert_eq!(sha256(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    #[test] fn exact_template() {
        let d = setup(); let f = fake(); add(d.path(), &f, request(), 1000).unwrap();
        let text = fs::read_to_string(d.path().join("etc/yum.repos.d/avalonos-sc-example-source.repo")).unwrap();
        assert_eq!(text, "# managed by AvalonOS Software Center\n[avalonos-sc-example-source]\nname=Example Source\nbaseurl=https://8.8.8.8/repo\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\nsslverify=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-sc-example-source\npriority=200\nskip_if_unavailable=0\nexcludepkgs=avalonos-*,kernel,kernel-*,glibc,glibc-*,systemd,systemd-*,sudo,openssl,openssl-*,polkit,polkit-*,pam,rpm,rpm-*,dnf,dnf5,dnf5-*,libdnf5,libdnf5-*,shim-*,grub2-*,selinux-policy,selinux-policy-*,flatpak,flatpak-*,greetd,bash,coreutils,filesystem,setup\n");
        assert_eq!(fs::read(d.path().join("etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-sc-example-source")).unwrap(), KEY);
    }
    #[test] fn changed_key_and_invalid_requests() {
        let d = setup(); let f = fake(); let mut r = request(); r.preview_key_sha256 = "0".repeat(64);
        assert_eq!(add(d.path(), &f, r, 1000), Err("key-changed")); assert!(!f.calls.borrow().contains(&core::RPMKEYS));
        for url in ["http://8.8.8.8", "https://u@8.8.8.8/", "https://8.8.8.8/?q=x", "https:///foo", "https://8.8.8.8/#x", "https://a/x,http://b/y", ",file:///x"] { let mut r = request(); r.baseurl = url.into(); assert_eq!(add(d.path(), &f, r, 1000), Err("invalid-input")); }
        let mut r = request(); r.name = "Fedоra".into(); assert_eq!(add(d.path(), &f, r, 1000), Err("invalid-input"));
        fs::write(d.path().join("etc/yum.repos.d/avalonos-sc-example-source.repo"), b"existing").unwrap();
        assert_eq!(add(d.path(), &f, request(), 1000), Err("collision"));
        assert_eq!(fs::read(d.path().join("etc/yum.repos.d/avalonos-sc-example-source.repo")).unwrap(), b"existing");
    }
    #[test] fn rejects_comma_joined_urls() {
        let d = setup(); let f = fake();
        for url in ["https://a/x,http://b/y", ",file:///x"] {
            let mut base = request(); base.baseurl = url.into();
            assert_eq!(add(d.path(), &f, base, 1000), Err("invalid-input"));
            let mut key = request(); key.key_url = url.into();
            assert_eq!(add(d.path(), &f, key, 1000), Err("invalid-input"));
        }
        assert!(d.path().join("etc/yum.repos.d").read_dir().unwrap().next().is_none());
    }
    #[test] fn scan_failure_removes_files() {
        let d = setup(); let mut f = fake(); f.scan_ok = false;
        assert_eq!(add(d.path(), &f, request(), 1000), Err("scan-failed"));
        assert!(!d.path().join("etc/yum.repos.d/avalonos-sc-example-source.repo").exists());
        assert!(!d.path().join("etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-sc-example-source").exists());
        assert!(f.args.borrow().iter().any(|a| a.iter().map(String::as_str).eq(["-e", "--", "gpg-pubkey-12345678-abcdef01"])));
    }
}
