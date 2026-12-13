//! Unattended updates. The selected configuration and all competing overrides
//! are checked before the shared repository policy gate is run.
use crate::autoupdate::core::{self, CoreError, Runner};
use nix::fcntl::{Flock, FlockArg, readlinkat, renameat};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LINK: &str = "50-avalonos-autoupdate.conf";
const SECURITY: &str = "/usr/share/avalonos/autoupdate/security.conf";
const ALL: &str = "/usr/share/avalonos/autoupdate/all.conf";
const LIMIT: u64 = 65536;
const SHORT: Duration = Duration::from_secs(120);
const LONG: Duration = Duration::from_secs(7200);
const SECURITY_TEXT: &str = include_str!("../../../packaging/sc-helper/autoupdate/security.conf");
const ALL_TEXT: &str = include_str!("../../../packaging/sc-helper/autoupdate/all.conf");

fn owner(root: &Path) -> u32 { if root == Path::new("/") { 0 } else { nix::unistd::geteuid().as_raw() } }
fn dir(path: &Path, uid: u32) -> Result<File, CoreError> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    let m = f.metadata()?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o7777 != 0o755 { return Err(CoreError::Invalid("unsafe directory")); }
    Ok(f)
}
fn runtime(root: &Path) -> Result<File, CoreError> {
    let path = root.join("run/avalonos");
    match fs::DirBuilder::new().mode(0o755).create(&path) {
        Ok(()) => (), Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (), Err(e) => return Err(e.into()),
    }
    dir(&path, owner(root))
}
fn at_path(dir: &File, name: &str) -> String { format!("/proc/self/fd/{}/{}", dir.as_raw_fd(), name) }
fn lock(dir: &File, uid: u32) -> Result<Flock<File>, CoreError> {
    let f = OpenOptions::new().read(true).write(true).create(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(at_path(dir, "autoupdate.lock"))?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != uid || m.nlink() != 1 || m.mode() & 0o7777 != 0o600 { return Err(CoreError::Invalid("unsafe lock")); }
    Flock::lock(f, FlockArg::LockExclusiveNonblock).map_err(|(_, e)| e.into())
}
fn read_file(path: &Path, uid: u32) -> Result<String, CoreError> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != uid || m.nlink() != 1 || m.mode() & 0o7777 != 0o644 { return Err(CoreError::Invalid("unsafe config")); }
    let mut data = Vec::new(); f.take(LIMIT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > LIMIT { return Err(CoreError::Invalid("config too large")); }
    String::from_utf8(data).map_err(|_| CoreError::Invalid("invalid config encoding"))
}
fn overrides(text: &str) -> Result<(), CoreError> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') { continue; }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 { continue; }
        let (key, value) = line.split_once('=').ok_or(CoreError::Invalid("invalid config"))?;
        let key = key.trim(); let value = value.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') || value.chars().any(char::is_control) { return Err(CoreError::Invalid("invalid config")); }
        if key.eq_ignore_ascii_case("reboot_command") || key.eq_ignore_ascii_case("upgrade_type") || key.eq_ignore_ascii_case("emit_via") || (key.eq_ignore_ascii_case("reboot") && value != "never") { return Err(CoreError::Invalid("conflicting config")); }
    }
    Ok(())
}
fn config(root: &Path) -> Result<&'static str, CoreError> {
    let uid = owner(root);
    let dnf = dir(&root.join("etc/dnf"), uid)?;
    let dropins = dir(&root.join("etc/dnf/automatic.conf.d"), uid)?;
    let (mode, target, expected) = match readlinkat(&dropins, LINK)? {
        p if p == SECURITY => ("security", SECURITY, SECURITY_TEXT),
        p if p == ALL => ("all", ALL, ALL_TEXT),
        _ => return Err(CoreError::Invalid("invalid mode")),
    };
    if read_file(&root.join(target.trim_start_matches('/')), uid)? != expected { return Err(CoreError::Invalid("modified selected config")); }
    match read_file(Path::new(&at_path(&dnf, "automatic.conf")), uid) {
        Ok(text) => overrides(&text)?,
        Err(CoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut count = 0usize;
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dropins.as_raw_fd()))? {
        let entry = entry?; count = count.checked_add(1).ok_or(CoreError::Invalid("too many configs"))?;
        if count > 1024 { return Err(CoreError::Invalid("too many configs")); }
        let name = entry.file_name();
        let name = name.to_str().ok_or(CoreError::Invalid("invalid filename"))?;
        if name == LINK { continue; }
        if !name.ends_with(".conf") { continue; }
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) { return Err(CoreError::Invalid("invalid filename")); }
        overrides(&read_file(Path::new(&at_path(&dropins, name)), uid)?)?;
    }
    Ok(mode)
}
fn status(dir: &File, uid: u32, value: &serde_json::Value) -> Result<(), CoreError> {
    let data = serde_json::to_vec(value)?;
    for n in 0..100u32 {
        let name = format!(".autoupdate.status.{}.{n}", std::process::id());
        let path = at_path(dir, &name);
        let mut f = match OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path) {
            Ok(f) => f, Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue, Err(e) => return Err(e.into()),
        };
        let result = (|| -> Result<(), CoreError> {
            let m = f.metadata()?;
            if m.uid() != uid || m.mode() & 0o7777 != 0o644 || !m.is_file() || m.nlink() != 1 { return Err(CoreError::Invalid("unsafe status temp")); }
            f.write_all(&data)?; f.write_all(b"\n")?; f.sync_all()?;
            renameat(dir, name.as_str(), dir, "autoupdate.status")?; dir.sync_all()?; Ok(())
        })();
        if result.is_err() { let _ = fs::remove_file(path); }
        return result;
    }
    Err(CoreError::Invalid("status temp exhaustion"))
}
fn run(root: &Path, runner: &dyn Runner, dir: &File) -> bool {
    let mut mode = "off"; let mut result = "refused"; let mut reboot_pending = false;
    if let Ok(selected) = config(root) {
        mode = selected;
        if core::scan_gate(runner).is_ok() {
            result = "failed";
            let update = runner.run(core::DNF5, &["automatic".into(), "--downloadupdates".into(), "--installupdates".into()], None, LONG);
            if matches!(update, Ok(ref out) if out.status.success()) {
                let verify = runner.run(core::BOOT_BASELINE, &["verify".into()], None, SHORT);
                if matches!(verify, Ok(ref out) if out.status.success()) {
                    match runner.run(core::DNF5, &["needs-restarting".into(), "-r".into()], None, SHORT) {
                        Ok(out) if out.status.code() == Some(0) => result = "ok",
                        Ok(out) if out.status.code() == Some(1) => { reboot_pending = true; result = "ok"; },
                        _ => (),
                    }
                }
            }
        }
    }
    // The automatic emitter does not guarantee a parseable transaction table.
    let entry = serde_json::json!({"verb":"autoupdate", "mode":mode, "result":result, "reboot_pending":reboot_pending});
    let logged = core::history_append(root, &entry).is_ok();
    if !logged { result = "failed"; }
    let time = SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|v| v.as_secs());
    let saved = match time { Some(time) => { let mut s = entry.clone(); s["result"] = result.into(); s["time"] = time.into(); status(dir, owner(root), &s).is_ok() }, None => false };
    if !saved { result = "failed"; }
    let journal = writeln!(io::stdout().lock(), "AVALONOS_AUTOUPDATE result={result} mode={mode} reboot_pending={reboot_pending}").is_ok();
    result == "ok" && logged && saved && journal
}
fn early_refusal() -> i32 {
    let _ = writeln!(io::stdout().lock(), "AVALONOS_AUTOUPDATE result=refused mode=off reboot_pending=false");
    1
}
pub fn entry() -> i32 {
    let args: Vec<_> = std::env::args_os().collect();
    let manual = args.len() == 2 && args[1] == "--manual-test";
    if nix::unistd::geteuid().as_raw() != 0 || !(args.len() == 1 || manual) || (!manual && std::env::var_os("INVOCATION_ID").is_none_or(|v| v.is_empty())) { return early_refusal(); }
    let root = Path::new("/");
    let d = match runtime(root) { Ok(d) => d, Err(_) => return early_refusal() };
    let _guard = match lock(&d, 0) { Ok(g) => g, Err(_) => return early_refusal() };
    if run(root, &core::SystemRunner, &d) { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::symlink;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};
    struct Fake { calls: RefCell<Vec<String>>, scan: i32, update: i32, verify: i32, reboot: i32 }
    impl Runner for Fake {
        fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
            self.calls.borrow_mut().push(format!("{program}:{}", args.join(" ")));
            let rc = if program == core::SCAN { self.scan } else if program == core::BOOT_BASELINE { self.verify } else if args[0] == "automatic" { assert_eq!(timeout, LONG); self.update } else { self.reboot };
            Ok(Output { status: ExitStatus::from_raw(rc << 8), stdout: vec![], stderr: vec![] })
        }
    }
    fn fake() -> Fake { Fake { calls: RefCell::new(vec![]), scan: 0, update: 0, verify: 0, reboot: 0 } }
    fn setup() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        for p in ["etc/dnf/automatic.conf.d", "usr/share/avalonos/autoupdate", "run", "var/lib/avalonos"] { fs::create_dir_all(t.path().join(p)).unwrap(); }
        fs::write(t.path().join(SECURITY.trim_start_matches('/')), SECURITY_TEXT).unwrap();
        fs::write(t.path().join(ALL.trim_start_matches('/')), ALL_TEXT).unwrap();
        symlink(SECURITY, t.path().join("etc/dnf/automatic.conf.d").join(LINK)).unwrap();
        t
    }
    fn execute(t: &tempfile::TempDir, f: &Fake) -> (bool, serde_json::Value) {
        let d = runtime(t.path()).unwrap(); let ok = run(t.path(), f, &d);
        let s = fs::read(t.path().join("run/avalonos/autoupdate.status")).unwrap();
        (ok, serde_json::from_slice(&s).unwrap())
    }
    #[test] fn resolves_and_rejects_tampering() {
        let t = setup(); assert_eq!(config(t.path()).unwrap(), "security");
        let link = t.path().join("etc/dnf/automatic.conf.d").join(LINK);
        fs::remove_file(&link).unwrap(); symlink(ALL, &link).unwrap(); assert_eq!(config(t.path()).unwrap(), "all");
        fs::remove_file(&link).unwrap(); symlink("/tmp/bad", &link).unwrap(); assert!(config(t.path()).is_err());
        fs::remove_file(&link).unwrap(); symlink(ALL, &link).unwrap();
        fs::write(t.path().join("etc/dnf/automatic.conf"), "[commands]\nreboot=when-needed\n").unwrap(); assert!(config(t.path()).is_err());
        fs::remove_file(t.path().join("etc/dnf/automatic.conf")).unwrap();
        fs::write(t.path().join("etc/dnf/automatic.conf.d/other.conf"), "[commands]\nreboot_command=bad\n").unwrap(); assert!(config(t.path()).is_err());
    }
    #[test] fn scan_failure_stops_and_records_refusal() {
        let t = setup(); let mut f = fake(); f.scan = 2;
        let (ok, s) = execute(&t, &f); assert!(!ok); assert_eq!(s["result"], "refused"); assert_eq!(f.calls.borrow().len(), 1);
    }
    #[test] fn failed_update_and_baseline_are_recorded() {
        for baseline in [false, true] {
            let t = setup(); let mut f = fake(); if baseline { f.verify = 1; } else { f.update = 1; }
            let (ok, s) = execute(&t, &f); assert!(!ok); assert_eq!(s["result"], "failed");
            let h = fs::read_to_string(t.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap(); assert_eq!(serde_json::from_str::<serde_json::Value>(&h).unwrap()["result"], "failed");
        }
    }
    #[test] fn success_records_reboot_and_history() {
        let t = setup(); let mut f = fake(); f.scan = 1; f.reboot = 1;
        let (ok, s) = execute(&t, &f); assert!(ok); assert_eq!(s["result"], "ok"); assert_eq!(s["reboot_pending"], true);
        assert_eq!(fs::metadata(t.path().join("run/avalonos/autoupdate.status")).unwrap().mode() & 0o777, 0o644);
        let h = fs::read_to_string(t.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap(); assert_eq!(serde_json::from_str::<serde_json::Value>(&h).unwrap()["mode"], "security");
    }
    #[test] fn unknown_package_count_is_omitted() {
        let t = setup(); let f = fake();
        let (ok, s) = execute(&t, &f); assert!(ok); assert!(s.get("packages").is_none());
        let h = fs::read_to_string(t.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&h).unwrap().get("packages").is_none());
    }
    #[test] fn lock_contention() {
        let t = setup(); let d = runtime(t.path()).unwrap(); let first = lock(&d, owner(t.path())).unwrap();
        assert!(lock(&d, owner(t.path())).is_err()); drop(first); assert!(lock(&d, owner(t.path())).is_ok());
    }
}
