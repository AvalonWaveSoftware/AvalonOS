use boot_integrity::{atomic_write_at as atomic_write, hash_file, valid_boot_path, Record};
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

const BASE: &str = "boot-baseline.v1";
fn bad(s: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, s) }
fn at(root: &Path, p: &str) -> PathBuf { root.join(p.trim_start_matches('/')) }
fn open_read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    if !f.metadata()?.is_file() { return Err(bad("not a regular file")); }
    let mut data = Vec::new(); f.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit { return Err(bad("file too large")); } Ok(data)
}
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) { Ok(_) => Ok(true), Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false), Err(e) => Err(e) }
}
fn private_dir(root: &Path, path: &Path) -> io::Result<File> {
    let uid = if cfg!(test) && root != Path::new("/") { nix::unistd::getuid().as_raw() } else { 0 };
    let relative = path.strip_prefix(root).map_err(|_| bad("invalid state directory path"))?;
    boot_integrity::private_dir(root, relative, uid)
}
fn runtime_dir(root: &Path, path: &Path) -> io::Result<File> {
    let uid = if cfg!(test) && root != Path::new("/") { nix::unistd::getuid().as_raw() } else { 0 };
    let relative = path.strip_prefix(root).map_err(|_| bad("invalid runtime directory path"))?;
    boot_integrity::runtime_dir(root, relative, uid)
}
fn open_state(dir: &File, name: &str, limit: u64) -> io::Result<Vec<u8>> {
    let f = boot_integrity::open_at(dir, name, OFlag::O_RDONLY | OFlag::O_NONBLOCK, Mode::empty())?;
    if !f.metadata()?.is_file() { return Err(bad("not a regular file")); }
    let mut data = Vec::new(); f.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit { return Err(bad("file too large")); } Ok(data)
}
fn lock(run: &File) -> io::Result<File> {
    let f = boot_integrity::open_at(run, "boot-baseline.lock", OFlag::O_RDWR | OFlag::O_CREAT, Mode::from_bits_truncate(0o600))?;
    if !f.metadata()?.is_file() { return Err(bad("invalid lock")); }
    f.lock()?; Ok(f)
}
fn list(dir: &Path, required: bool) -> io::Result<Vec<PathBuf>> {
    let meta = match fs::symlink_metadata(dir) { Ok(m) => m, Err(e) if !required && e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()), Err(e) => return Err(e) };
    if !meta.is_dir() || meta.file_type().is_symlink() { return Err(bad("invalid boot directory")); }
    let mut out = Vec::new();
    for item in fs::read_dir(dir)? { out.push(item?.path()); if out.len() > 8192 { return Err(bad("too many boot files")); } }
    out.sort(); Ok(out)
}
fn name(p: &Path) -> io::Result<&str> { p.file_name().and_then(|s| s.to_str()).ok_or_else(|| bad("invalid filename")) }
fn check_parents(base: &Path, rel: &str) -> io::Result<()> {
    let mut p = base.to_path_buf();
    for part in rel.split('/') {
        p.push(part);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => return Err(bad("invalid boot directory")),
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn select(root: &Path) -> io::Result<BTreeMap<String, boot_integrity::Entry>> {
    let boot = at(root, "/boot");
    let canonical_boot = fs::canonicalize(&boot)?;
    if fs::symlink_metadata(&boot)?.file_type().is_symlink() { return Err(bad("boot is a symlink")); }
    for rel in ["loader/entries", "grub2", "efi/EFI"] { check_parents(&boot, rel)?; }
    let mut selected = Vec::new();
    for p in list(&boot, true)? { let n = name(&p)?; if n.starts_with("vmlinuz-") || (n.starts_with("initramfs-") && n.ends_with(".img")) { selected.push(p); } }
    for p in list(&boot.join("loader/entries"), false)? { if name(&p)?.ends_with(".conf") { selected.push(p); } }
    for p in [boot.join("grub2/grub.cfg"), boot.join("grub2/user.cfg")] { if exists(&p)? { selected.push(p); } }
    let efi = boot.join("efi/EFI");
    for vendor in list(&efi, false)? {
        for p in list(&vendor, true)? { let n = name(&p)?; if n == "grub.cfg" || (n.ends_with(".efi") && (n.starts_with("shim") || n.starts_with("grub") || n.starts_with("mm"))) { selected.push(p); } }
    }
    let mut files = BTreeMap::new();
    for p in selected {
        // Reject symlinks in every component, not just at the leaf.
        let rel = p.strip_prefix(&boot).map_err(|_| bad("outside boot"))?;
        let mut walk = boot.clone();
        for c in rel.components() { walk.push(c); if fs::symlink_metadata(&walk)?.file_type().is_symlink() { return Err(bad("symlink in boot path")); } }
        let canonical = fs::canonicalize(&p)?;
        if !canonical.starts_with(&canonical_boot) { return Err(bad("path outside boot")); }
        let path = format!("/boot/{}", rel.to_str().ok_or_else(|| bad("invalid path"))?);
        if !valid_boot_path(&path) { return Err(bad("invalid boot path")); }
        let entry = if path.starts_with("/boot/loader/entries/") && path.ends_with(".conf") {
            let data = open_read(&p, 1024 * 1024)?;
            check_bls(&data)?;
            boot_integrity::Entry { digest: hex::encode(&Sha256::digest(&data)[..]), size: data.len() as u64 }
        } else { hash_file(&p)? };
        files.insert(path, entry);
    }
    Ok(files)
}
// Only these GRUB variables are treated as grubenv-backed. Other expansions
// are allowed; literal dollar signs and comments do not affect boot options.
fn check_bls(data: &[u8]) -> io::Result<()> {
    let text = std::str::from_utf8(data).map_err(|_| bad("invalid BLS entry UTF-8"))?;
    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with('#') { continue; }
        let Some((key, value)) = line.split_once(char::is_whitespace) else { continue; };
        if !matches!(key, "options" | "linux" | "initrd" | "devicetree") { continue; }
        let bytes = value.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'$' { i += 1; continue; }
            i += 1;
            if i < bytes.len() && bytes[i] == b'{' { i += 1; }
            let start = i;
            if i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
                let name = &value[start..i];
                if matches!(name, "kernelopts" | "tuned_params" | "tuned_initrd" | "next_entry" | "saved_entry" | "boot_indeterminate" | "boot_success" | "boot_counter") {
                    return Err(bad(&format!("BLS entry references grubenv variable: {name}")));
                }
            }
        }
    }
    Ok(())
}
fn valid_entry(value: &str) -> bool {
    value.len() <= 512 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}
fn saved(root: &Path) -> io::Result<(String, String)> {
    check_parents(&at(root, "/boot"), "grub2")?;
    let p = at(root, "/boot/grub2/grubenv");
    if !exists(&p)? { return Ok((String::new(), String::new())); }
    // grubenv is deliberately not hashed: GRUB rewrites it on boot.
    let data = open_read(&p, 65536)?;
    let text = std::str::from_utf8(&data).map_err(|_| bad("invalid grubenv"))?;
    let mut saved = None;
    let mut next = None;
    for line in text.lines() {
        let (slot, value, error) = if let Some(v) = line.strip_prefix("saved_entry=") {
            (&mut saved, v, "invalid saved_entry")
        } else if let Some(v) = line.strip_prefix("next_entry=") {
            (&mut next, v, "invalid next_entry")
        } else { continue; };
        if slot.is_some() || value.is_empty() || !valid_entry(value) { return Err(bad(error)); }
        *slot = Some(value.to_owned());
    }
    Ok((saved.unwrap_or_default(), next.unwrap_or_default()))
}
#[derive(Debug)]
struct Snapshot { record: Record, saved: String, next: String }
fn grubby_output(program: &str, args: &[&str], timeout: Duration) -> io::Result<Vec<u8>> {
    let mut child = Command::new(program).args(args).env_clear().env("PATH", "/usr/sbin:/usr/bin")
        .env("LC_ALL", "C.UTF-8").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).process_group(0).spawn()?;
    let Some(stdout) = child.stdout.take() else { boot_integrity::kill_process_group(&mut child); return Err(bad("missing grubby output")); };
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut data = Vec::new();
        let result = stdout.take(4097).read_to_end(&mut data).map(|_| data);
        let _ = tx.send(result);
    });
    let start = Instant::now();
    let mut output = None;
    let mut status = None;
    let result = loop {
        if output.is_none() { if let Ok(result) = rx.try_recv() { match result {
            Ok(data) if data.len() <= 4096 => output = Some(data),
            Ok(_) => break Err(bad("grubby output too large")),
            Err(e) => break Err(e),
        } } }
        if status.is_none() { match child.try_wait() { Ok(value) => status = value, Err(e) => break Err(e) } }
        if let (Some(status), Some(_)) = (&status, &output) {
            break if status.success() { Ok(output.take().unwrap_or_default()) } else { Err(bad("grubby failed")) };
        }
        if start.elapsed() >= timeout { break Err(io::Error::new(io::ErrorKind::TimedOut, "grubby timeout")); }
        thread::sleep(Duration::from_millis(10));
    };
    if result.is_err() && status.is_none() { boot_integrity::kill_process_group(&mut child); }
    result
}
fn snapshot(root: &Path) -> io::Result<Snapshot> {
    let files = select(root)?;
    let default = if root == Path::new("/") {
        let out = grubby_output("/usr/sbin/grubby", &["--default-kernel"], Duration::from_secs(10))?;
        std::str::from_utf8(&out).map_err(|_| bad("invalid grubby output"))?.trim_end_matches('\n').to_owned()
    } else { files.keys().find(|p| p.starts_with("/boot/vmlinuz-")).cloned().ok_or_else(|| bad("no kernel"))? };
    let record = Record { default, files }; record.encode()?;
    let (saved, next) = saved(root)?;
    Ok(Snapshot { record, saved, next })
}
fn encode(s: &Snapshot) -> io::Result<Vec<u8>> {
    if !valid_entry(&s.saved) || !valid_entry(&s.next) { return Err(bad("invalid entry record")); }
    let mut data = s.record.encode()?;
    data.extend_from_slice(format!("saved_entry={}\nnext_entry={}\n", hex::encode(s.saved.as_bytes()), hex::encode(s.next.as_bytes())).as_bytes());
    Ok(data)
}
fn decode_value(line: &str, prefix: &str) -> io::Result<String> {
    let h = line.strip_prefix(prefix).ok_or_else(|| bad("invalid entry record"))?;
    if h.len() > 1024 { return Err(bad("invalid entry record")); }
    let bytes = hex::decode(h).map_err(|_| bad("invalid entry record"))?;
    let value = String::from_utf8(bytes).map_err(|_| bad("invalid entry record"))?;
    if !valid_entry(&value) { return Err(bad("invalid entry record")); }
    Ok(value)
}
fn decode(data: &[u8]) -> io::Result<Snapshot> {
    let text = std::str::from_utf8(data).map_err(|_| bad("invalid baseline"))?;
    let text = text.strip_suffix('\n').ok_or_else(|| bad("invalid baseline"))?;
    let (before_last, last) = text.rsplit_once('\n').ok_or_else(|| bad("invalid baseline"))?;
    let (record, saved_line, next) = if last.starts_with("next_entry=") {
        let (record, saved_line) = before_last.rsplit_once('\n').ok_or_else(|| bad("missing saved_entry"))?;
        (record, saved_line, decode_value(last, "next_entry=")?)
    } else { (before_last, last, String::new()) };
    let saved = decode_value(saved_line, "saved_entry=")?;
    // Record::parse accepts a final line without a newline.
    Ok(Snapshot { record: Record::parse(record.as_bytes())?, saved, next })
}
fn has_entry(record: &Record, value: &str) -> bool {
    record.files.keys().any(|p| p.strip_prefix("/boot/loader/entries/").and_then(|x| x.strip_suffix(".conf")) == Some(value))
}
fn changed(old: &Snapshot, new: &Snapshot) -> bool {
    !old.record.changed_paths(&new.record).is_empty() || old.record.default != new.record.default ||
        (old.saved != new.saved && !has_entry(&old.record, &new.saved)) ||
        (!new.next.is_empty() && !has_entry(&old.record, &new.next))
}
fn load(dir: &File) -> io::Result<Option<Snapshot>> {
    match open_state(dir, BASE, 4 * 1024 * 1024) { Ok(b) => Ok(Some(decode(&b)?)), Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None), Err(e) => Err(e) }
}
fn marker(dir: &File, n: &str) -> io::Result<bool> { boot_integrity::exists_at(dir, n) }
fn log(dir: &File, event: &str, paths: &[String]) -> io::Result<()> {
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| bad("clock before epoch"))?.as_secs();
    // Paths are JSON-escaped without adding a serialization dependency.
    let quote = |s: &str| {
        let mut out = String::from("\"");
        for c in s.chars() { match c { '\\' => out.push_str("\\\\"), '"' => out.push_str("\\\""), c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)), _ => out.push(c) } }
        out.push('"'); out
    };
    let line = format!("{{\"time\":{timestamp},\"event\":{},\"paths\":[{}]}}\n", quote(event), paths.iter().map(|p| quote(p)).collect::<Vec<_>>().join(","));
    let mut f = boot_integrity::open_at(dir, "boot-baseline.log", OFlag::O_WRONLY | OFlag::O_APPEND | OFlag::O_CREAT, Mode::from_bits_truncate(0o600))?;
    if !f.metadata()?.is_file() { return Err(bad("invalid log")); } f.write_all(line.as_bytes())?; f.sync_all()?; dir.sync_all()
}
fn identity(root: &Path) -> io::Result<(String, String)> {
    let boot = String::from_utf8(open_read(&at(root, "/proc/sys/kernel/random/boot_id"), 128)?).map_err(|_| bad("invalid boot id"))?.trim().to_owned();
    if boot.len() != 36 || !boot.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') { return Err(bad("invalid boot id")); }
    let status = String::from_utf8(open_read(&at(root, "/proc/self/status"), 65536)?).map_err(|_| bad("invalid process status"))?;
    let ppid = status.lines().find_map(|l| l.strip_prefix("PPid:")).ok_or_else(|| bad("missing parent pid"))?.trim();
    if ppid.is_empty() || !ppid.bytes().all(|b| b.is_ascii_digit()) { return Err(bad("invalid parent pid")); }
    Ok((boot, ppid.to_owned()))
}
fn refuse(dir: &File, paths: &[String]) -> io::Result<()> {
    eprintln!("boot-baseline: refresh refused; administrator review required");
    atomic_write(dir, "boot-baseline.unreconciled", b"refresh refused\n")?;
    atomic_write(dir, "boot-baseline.alarm", b"refresh refused\n")?;
    log(dir, "refused", paths)
}
pub fn run(root: &Path, verb: &str) -> io::Result<i32> {
    let dir = at(root, "/var/lib/avalonos"); let runtime = at(root, "/run/avalonos");
    let dir = private_dir(root, &dir)?; let runtime = runtime_dir(root, &runtime)?; let _lock = lock(&runtime)?;
    if verb == "pre" {
        boot_integrity::remove_at(&runtime, "boot-baseline.prestate")?;
    }
    let old = match load(&dir) {
        Ok(old) => old,
        Err(e) if verb == "post" => {
            boot_integrity::remove_at(&runtime, "boot-baseline.prestate")?;
            refuse(&dir, &[])?; return Err(e);
        },
        Err(e) => return Err(e),
    };
    match verb {
        "init" => {
            if old.is_some() || !marker(&dir, "user-ready")? || marker(&dir, "boot-baseline.unreconciled")? || marker(&dir, "boot-baseline.log")? { return Err(bad("init not permitted")); }
            atomic_write(&dir, BASE, &encode(&snapshot(root)?)?)?; log(&dir, "initialized", &[])?; Ok(0)
        }
        "verify" => {
            if marker(&dir, "boot-baseline.alarm")? || marker(&dir, "boot-baseline.unreconciled")? { return Ok(1); }
            match old { None => Ok(if marker(&dir, "user-ready")? { 1 } else { 0 }), Some(old) => match snapshot(root) { Ok(now) => Ok(i32::from(changed(&old, &now))), Err(e) => { eprintln!("boot-baseline: snapshot failed: {e}"); Ok(1) } } }
        }
        "pre" => {
            let state = match &old { None => "NOBASE", Some(o) => match snapshot(root) { Ok(n) if !changed(o, &n) && !marker(&dir, "boot-baseline.alarm")? && !marker(&dir, "boot-baseline.unreconciled")? => "OK", _ => "MISMATCH" } };
            let (boot, ppid) = identity(root)?; let mut nonce = [0u8; 16];
            File::open(at(root, "/dev/urandom"))?.read_exact(&mut nonce)?;
            atomic_write(&runtime, "boot-baseline.prestate", format!("{state} {boot} {} {ppid}\n", hex::encode(nonce)).as_bytes())?; Ok(0)
        }
        "post" => {
            let pre = open_state(&runtime, "boot-baseline.prestate", 512).ok();
            boot_integrity::remove_at(&runtime, "boot-baseline.prestate")?;
            let state = pre.as_deref().and_then(|b| std::str::from_utf8(b).ok()).and_then(|s| {
                let parts: Vec<_> = s.split_whitespace().collect(); let (boot, ppid) = identity(root).ok()?;
                if parts.len() == 4 && parts[1] == boot && parts[3] == ppid && parts[2].len() == 32 && parts[2].bytes().all(|b| b.is_ascii_hexdigit()) && matches!(parts[0], "OK" | "MISMATCH" | "NOBASE") { Some(parts[0].to_owned()) } else { None }
            });
            let Some(old) = old else { if marker(&dir, "user-ready")? { refuse(&dir, &[])?; } return Ok(0); };
            let now = match snapshot(root) { Ok(n) => n, Err(_) => { refuse(&dir, &[])?; return Ok(0); } };
            let paths = old.record.changed_paths(&now.record);
            if state.as_deref() == Some("MISMATCH") || marker(&dir, "boot-baseline.alarm")? || marker(&dir, "boot-baseline.unreconciled")? || (state.as_deref() != Some("OK") && changed(&old, &now)) { refuse(&dir, &paths)?; }
            else if state.as_deref() == Some("OK") {
                atomic_write(&dir, "boot-baseline.prev", &encode(&old)?)?;
                atomic_write(&dir, BASE, &encode(&now)?)?; log(&dir, "refreshed", &paths)?;
            }
            Ok(0)
        }
        _ => Err(bad("invalid verb"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use tempfile::TempDir;
    fn put(root: &Path, path: &str, data: &[u8]) {
        let p = at(root, path); fs::create_dir_all(p.parent().expect("parent")).expect("mkdir"); fs::write(p, data).expect("write");
    }
    fn fixture() -> TempDir {
        let d = tempfile::tempdir().expect("tempdir"); let r = d.path();
        put(r, "/boot/vmlinuz-1", b"kernel"); put(r, "/boot/initramfs-1.img", b"initramfs");
        put(r, "/boot/loader/entries/entry-1.conf", b"entry"); put(r, "/boot/grub2/grub.cfg", b"grub");
        put(r, "/boot/grub2/user.cfg", b"user"); put(r, "/boot/grub2/grubenv", b"saved_entry=entry-1\n");
        put(r, "/proc/sys/kernel/random/boot_id", b"12345678-1234-1234-1234-123456789abc\n");
        put(r, "/proc/self/status", b"PPid:\t123\n"); put(r, "/dev/urandom", &[7; 16]);
        let dir = at(r, "/var/lib/avalonos"); fs::create_dir_all(&dir).expect("state"); fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
        put(r, "/var/lib/avalonos/user-ready", b""); fs::create_dir_all(at(r, "/run")).expect("run parent"); d
    }
    #[test] fn grubby_runner_enforces_bounds() {
        assert_eq!(grubby_output("/bin/sh", &["-c", "printf kernel"], Duration::from_secs(2)).expect("output"), b"kernel");
        assert!(grubby_output("/bin/sh", &["-c", "exit 1"], Duration::from_secs(2)).is_err());
        assert!(grubby_output("/bin/sh", &["-c", "yes x | head -c 4097"], Duration::from_secs(2)).is_err());
        assert!(grubby_output("/bin/sh", &["-c", "exec sleep 2"], Duration::from_millis(50)).is_err());
        assert_eq!(grubby_output("/bin/sh", &["-c", "sleep 0.3 & exit 0"], Duration::from_millis(50)).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
    #[test] fn private_directory_creation_repair_and_refusals() {
        let d = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::getuid().as_raw();
        let path = d.path().join("state");
        boot_integrity::private_dir(d.path(), Path::new("state"), uid).expect("create");
        assert_eq!(fs::metadata(&path).expect("metadata").mode() & 0o7777, 0o700);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("loosen");
        boot_integrity::private_dir(d.path(), Path::new("state"), uid).expect("repair");
        assert_eq!(fs::metadata(&path).expect("metadata").mode() & 0o7777, 0o700);
        for mode in [0o720, 0o702] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("writable mode");
            assert_eq!(boot_integrity::private_dir(d.path(), Path::new("state"), uid).unwrap_err().to_string(), "insecure state directory");
            assert_eq!(fs::metadata(&path).expect("metadata").mode() & 0o7777, mode);
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("restore");
        assert!(boot_integrity::private_dir(d.path(), Path::new("state"), uid.checked_add(1).expect("uid")).is_err());
        let target = d.path().join("target"); fs::create_dir(&target).expect("target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).expect("target mode");
        symlink(&target, d.path().join("link")).expect("symlink");
        assert!(boot_integrity::private_dir(d.path(), Path::new("link"), uid).is_err());
        assert_eq!(fs::metadata(&target).expect("metadata").mode() & 0o7777, 0o755);
        fs::write(d.path().join("file"), b"data").expect("file");
        assert!(boot_integrity::private_dir(d.path(), Path::new("file"), uid).is_err());
    }
    #[test] fn init_refresh_and_deleted_baseline() {
        let d = fixture(); let r = d.path(); assert_eq!(run(r, "init").expect("init"), 0); assert_eq!(run(r, "verify").expect("verify"), 0);
        assert_eq!(fs::metadata(at(r, "/var/lib/avalonos")).expect("state").mode() & 0o7777, 0o700);
        assert_eq!(fs::metadata(at(r, "/run/avalonos")).expect("runtime").mode() & 0o7777, 0o755);
        run(r, "pre").expect("pre"); put(r, "/boot/vmlinuz-2", b"new"); run(r, "post").expect("post");
        assert_eq!(run(r, "verify").expect("verify"), 0); assert!(at(r, "/var/lib/avalonos/boot-baseline.prev").exists());
        fs::remove_file(at(r, "/var/lib/avalonos/boot-baseline.v1")).expect("delete"); assert_eq!(run(r, "verify").expect("verify"), 1); assert!(run(r, "init").is_err());
    }
    #[test] fn mismatch_refuses_and_persists() {
        let d = fixture(); let r = d.path(); run(r, "init").expect("init"); let old = fs::read(at(r, "/var/lib/avalonos/boot-baseline.v1")).expect("baseline");
        put(r, "/boot/initramfs-1.img", b"Initramfs"); assert_eq!(run(r, "verify").expect("verify"), 1);
        run(r, "pre").expect("pre"); put(r, "/boot/vmlinuz-1", b"updated"); run(r, "post").expect("post");
        assert_eq!(fs::read(at(r, "/var/lib/avalonos/boot-baseline.v1")).expect("baseline"), old);
        assert!(at(r, "/var/lib/avalonos/boot-baseline.unreconciled").exists()); assert_eq!(run(r, "verify").expect("verify"), 1);
    }
    #[test] fn symlink_and_saved_entry() {
        let d = fixture(); let r = d.path(); run(r, "init").expect("init");
        put(r, "/boot/grub2/grubenv", b"saved_entry=unknown\n"); assert_eq!(run(r, "verify").expect("verify"), 1);
        put(r, "/boot/grub2/grubenv", b"saved_entry=entry-1\n");
        fs::remove_file(at(r, "/boot/vmlinuz-1")).expect("remove"); symlink("initramfs-1.img", at(r, "/boot/vmlinuz-1")).expect("link");
        assert_eq!(run(r, "verify").expect("verify"), 1);
    }
    #[test] fn stale_prestate_cannot_authorize_refresh() {
        let d = fixture(); let r = d.path(); run(r, "init").expect("init"); run(r, "pre").expect("pre");
        put(r, "/proc/self/status", b"PPid:\t124\n"); put(r, "/boot/vmlinuz-1", b"changed"); run(r, "post").expect("post");
        assert!(at(r, "/var/lib/avalonos/boot-baseline.alarm").exists()); assert_eq!(run(r, "verify").expect("verify"), 1);
    }
    #[test] fn next_entry_validation_and_selection() {
        let d = fixture(); let r = d.path();
        assert_eq!(saved(r).expect("absent next").1, "");
        put(r, "/boot/grub2/grubenv", b"saved_entry=entry-1\nnext_entry=entry-1\n");
        assert_eq!(saved(r).expect("valid next").1, "entry-1");
        for value in ["next_entry=\n".to_owned(), "next_entry=bad/value\n".to_owned(),
            format!("next_entry={}\n", "a".repeat(513)),
            "next_entry=entry-1\nnext_entry=entry-1\n".to_owned()] {
            put(r, "/boot/grub2/grubenv", value.as_bytes());
            assert_eq!(saved(r).expect_err("invalid next").to_string(), "invalid next_entry");
        }
        put(r, "/boot/grub2/grubenv", b"saved_entry=entry-1\n");
        run(r, "init").expect("init");
        put(r, "/boot/grub2/grubenv", b"saved_entry=entry-1\nnext_entry=entry-1\n");
        assert_eq!(run(r, "verify").expect("hashed next"), 0);
        put(r, "/boot/grub2/grubenv", b"saved_entry=entry-1\nnext_entry=unknown\n");
        assert_eq!(run(r, "verify").expect("unhashed next"), 1);
        let now = snapshot(r).expect("snapshot");
        assert!(changed(&now, &now), "an unchanged unknown next entry must fail");
    }
    #[test] fn baseline_compatibility_and_next_round_trip() {
        let d = fixture(); let mut current = snapshot(d.path()).expect("snapshot");
        let mut old = current.record.encode().expect("record");
        old.extend_from_slice(format!("saved_entry={}\n", hex::encode(current.saved.as_bytes())).as_bytes());
        let decoded = decode(&old).expect("old baseline");
        assert_eq!(decoded.saved, "entry-1"); assert_eq!(decoded.next, "");
        current.next = "entry-1".to_owned();
        let decoded = decode(&encode(&current).expect("encode")).expect("decode");
        assert_eq!(decoded.next, current.next); assert!(!changed(&current, &decoded));
        assert!(decode(format!("{}next_entry=zz\n", String::from_utf8(old).expect("utf8")).as_bytes()).is_err());
    }
    #[test] fn bls_grubenv_expansions_fail_closed() {
        let d = fixture(); let r = d.path(); let path = "/boot/loader/entries/entry-1.conf";
        let normal = b"title Fedora Linux (6.18) 44\nversion 6.18\nlinux /vmlinuz-6.18\ninitrd /initramfs-6.18.img\noptions root=UUID=1234 ro quiet\n# options $kernelopts\n";
        put(r, path, normal); run(r, "init").expect("normal Fedora entry");
        assert_eq!(run(r, "verify").expect("normal verify"), 0);
        for (key, variable) in [("options", "$kernelopts"), ("options", "${tuned_params}"),
            ("initrd", "$tuned_initrd"), ("linux", "$next_entry"),
            ("devicetree", "$saved_entry"), ("options", "$boot_indeterminate"),
            ("options", "$boot_success"), ("options", "$boot_counter")] {
            put(r, path, format!("{key} {variable}\n").as_bytes());
            assert!(snapshot(r).expect_err("rejected expansion").to_string().contains("BLS entry references grubenv variable"));
            assert_eq!(run(r, "verify").expect("verify fail closed"), 1);
        }
        assert!(check_bls(b"options root=$other cost=$5\n# options $kernelopts\ntitle $kernelopts\n").is_ok());
        assert!(check_bls(b"options $kernelopts_suffix\n").is_ok());
    }

}
