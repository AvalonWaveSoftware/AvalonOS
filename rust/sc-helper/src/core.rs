//! Shared primitives for privileged Software Center wrappers.
#![allow(dead_code)]
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use nix::fcntl::{Flock, FlockArg};
use nix::unistd::{getgrouplist, Group, Uid, User};
use serde::de::DeserializeOwned;

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAIL: i32 = 1;
pub const EXIT_INVALID: i32 = 2;
pub const EXIT_DRIFT: i32 = 75;
pub const DNF5: &str = "/usr/bin/dnf5";
pub const RPM: &str = "/usr/bin/rpm";
pub const RPMKEYS: &str = "/usr/bin/rpmkeys";
pub const FLATPAK: &str = "/usr/bin/flatpak";
pub const CURL: &str = "/usr/bin/curl";
pub const SETPRIV: &str = "/usr/bin/setpriv";
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
pub const BOOT_BASELINE: &str = "/usr/libexec/avalonos/boot-baseline";
pub const SCAN: &str = "/usr/libexec/avalonos/dnf-config-scan";
const STREAM_CAP: usize = 8 * 1024 * 1024;
const HISTORY_CAP: usize = 64 * 1024;
const HISTORY_ROTATE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum CoreError {
    Io(io::Error), Invalid(&'static str), Unauthorized, Timeout, OutputLimit,
    ScanFailed(String), ScanError, HistoryFailed, Json(serde_json::Error),
}
impl From<io::Error> for CoreError { fn from(e: io::Error) -> Self { Self::Io(e) } }
impl From<serde_json::Error> for CoreError { fn from(e: serde_json::Error) -> Self { Self::Json(e) } }
impl From<nix::errno::Errno> for CoreError { fn from(e: nix::errno::Errno) -> Self { Self::Io(io::Error::from_raw_os_error(e as i32)) } }

pub struct Caller { pub uid: u32, pub user: User }
fn parse_uid(s: &str) -> Result<u32, CoreError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { return Err(CoreError::Unauthorized); }
    let uid = s.parse::<u32>().map_err(|_| CoreError::Unauthorized)?;
    if uid == u32::MAX { return Err(CoreError::Unauthorized); }
    Ok(uid)
}
pub fn privileged_entry() -> Result<Caller, CoreError> {
    let uid = parse_uid(&std::env::var("PKEXEC_UID").map_err(|_| CoreError::Unauthorized)?)?;
    let user = User::from_uid(Uid::from_raw(uid))?.ok_or(CoreError::Unauthorized)?;
    let wheel = Group::from_name("wheel")?.ok_or(CoreError::Unauthorized)?;
    let name = CString::new(user.name.as_bytes()).map_err(|_| CoreError::Unauthorized)?;
    if !getgrouplist(&name, user.gid)?.contains(&wheel.gid) { return Err(CoreError::Unauthorized); }
    std::env::set_current_dir("/")?;
    Ok(Caller { uid, user })
}
fn read_limited<T: DeserializeOwned>(reader: impl Read, max: usize) -> Result<T, CoreError> {
    let limit = u64::try_from(max).ok().and_then(|n| n.checked_add(1)).ok_or(CoreError::Invalid("request limit"))?;
    let mut bytes = Vec::new();
    reader.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > max { return Err(CoreError::Invalid("request too large")); }
    Ok(serde_json::from_slice(&bytes)?)
}
pub fn read_request<T: DeserializeOwned>(max: usize) -> Result<T, CoreError> { read_limited(io::stdin().lock(), max) }
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() && !matches!(*c as u32, 0x061c | 0x200e..=0x200f | 0x202a..=0x202e | 0x2066..=0x206f)).collect()
}
pub fn progress(msg: &str) { let _ = writeln!(io::stdout().lock(), "{}", serde_json::json!({"type":"progress", "msg":clean(msg)})); }
pub fn result(ok: bool, code: &str, detail: serde_json::Value) { let _ = writeln!(io::stdout().lock(), "{}", serde_json::json!({"type":"result", "ok":ok, "code":code, "detail":detail})); }

// Only absolute, normalized paths can be mapped beneath the test root.
fn rooted(root: &Path, path: &Path) -> Result<PathBuf, CoreError> {
    if !path.is_absolute() || path.components().any(|c| !matches!(c, Component::RootDir | Component::Normal(_))) { return Err(CoreError::Invalid("invalid path")); }
    Ok(root.join(path.strip_prefix("/").map_err(|_| CoreError::Invalid("invalid path"))?))
}
fn secure_dir(path: &Path, mode: u32) -> Result<(), CoreError> {
    match fs::DirBuilder::new().mode(mode).create(path) { Ok(()) => (), Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (), Err(e) => return Err(e.into()) }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.mode() & 0o022 != 0 || (mode == 0o700 && meta.mode() & 0o077 != 0) || meta.uid() != nix::unistd::geteuid().as_raw() { return Err(CoreError::Invalid("unsafe directory")); }
    Ok(())
}
fn regular(file: &File, private: bool) -> Result<(), CoreError> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != nix::unistd::geteuid().as_raw() || (private && meta.mode() & 0o077 != 0) { return Err(CoreError::Invalid("unsafe file")); }
    Ok(())
}
pub struct HelperLock { _file: Flock<File> }
impl HelperLock {
    pub fn acquire(root: &Path) -> Result<Self, CoreError> { Self::acquire_for(root, Duration::from_secs(30)) }
    fn acquire_for(root: &Path, timeout: Duration) -> Result<Self, CoreError> {
        let dir = rooted(root, Path::new("/run/avalonos"))?;
        secure_dir(&dir, 0o755)?;
        let mut file = OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(dir.join("sc.lock"))?;
        regular(&file, true)?;
        let start = Instant::now();
        loop {
            match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(lock) => return Ok(Self { _file: lock }),
                Err((f, e)) if e == nix::errno::Errno::EWOULDBLOCK => { file = f; if start.elapsed() >= timeout { return Err(CoreError::Timeout); } std::thread::sleep(Duration::from_millis(50).min(timeout.saturating_sub(start.elapsed()))); }
                Err((_, e)) => return Err(e.into()),
            }
        }
    }
}

pub trait Runner { fn run(&self, prog: &'static str, args: &[String], stdin: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError>; }
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScanVerdict { Pass, Warn }
pub fn scan_gate(runner: &dyn Runner) -> Result<ScanVerdict, CoreError> {
    let output = runner.run(SCAN, &[], None, Duration::from_secs(120))?;
    if output.status.signal().is_some() { return Err(CoreError::ScanError); }
    match output.status.code() {
        Some(0) => Ok(ScanVerdict::Pass),
        Some(1) => Ok(ScanVerdict::Warn),
        _ => Err(CoreError::ScanError),
    }
}
pub struct SystemRunner;
impl Runner for SystemRunner {
    fn run(&self, prog: &'static str, args: &[String], stdin: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
        if ![DNF5, RPM, RPMKEYS, FLATPAK, CURL, SETPRIV, SCAN, SYSTEMCTL, BOOT_BASELINE].contains(&prog) { return Err(CoreError::Invalid("program not allowed")); }
        let mut child = Command::new(prog).args(args).env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let (tx, rx) = mpsc::channel();
        let streams: [Option<Box<dyn Read + Send>>; 2] = [child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>), child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>)];
        for (index, stream) in streams.into_iter().enumerate() {
            let Some(stream) = stream else { let _ = child.kill(); let _ = child.wait(); return Err(CoreError::Invalid("missing output pipe")); };
            let tx = tx.clone();
            std::thread::spawn(move || { let mut data = Vec::new(); let r = stream.take((STREAM_CAP + 1) as u64).read_to_end(&mut data); let _ = tx.send((index, r.map(|_| data))); });
        }
        if let Some(input) = stdin {
            let Some(mut pipe) = child.stdin.take() else { let _ = child.kill(); let _ = child.wait(); return Err(CoreError::Invalid("missing input pipe")); };
            let input = input.to_vec(); let tx = tx.clone();
            std::thread::spawn(move || { let r = pipe.write_all(&input).map(|_| Vec::new()); let _ = tx.send((2, r)); });
        }
        drop(tx);
        let start = Instant::now(); let mut out = None; let mut err = None; let mut input_done = stdin.is_none(); let mut status = None;
        let outcome = loop {
            while let Ok((i, r)) = rx.try_recv() {
                match r {
                    Err(e) => { out = Some(Err(CoreError::Io(e))); break; },
                    Ok(data) if data.len() > STREAM_CAP => { out = Some(Err(CoreError::OutputLimit)); break; }
                    Ok(data) => match i { 0 => out = Some(Ok(data)), 1 => err = Some(data), _ => input_done = true },
                }
            }
            if matches!(out, Some(Err(_))) { break Err(out.take().and_then(Result::err).unwrap_or(CoreError::OutputLimit)); }
            match child.try_wait() { Ok(Some(s)) => status = Some(s), Ok(None) => (), Err(e) => break Err(e.into()) }
            if status.is_some() && out.is_some() && err.is_some() && input_done {
                break Ok(Output { status: status.take().ok_or(CoreError::Invalid("missing status"))?, stdout: out.take().ok_or(CoreError::Invalid("missing stdout"))??, stderr: err.take().ok_or(CoreError::Invalid("missing stderr"))? });
            }
            if start.elapsed() >= timeout { break Err(CoreError::Timeout); }
            std::thread::sleep(Duration::from_millis(10).min(timeout.saturating_sub(start.elapsed())));
        };
        if outcome.is_err() { let _ = child.kill(); let _ = child.wait(); }
        outcome
    }
}

fn previous(path: &Path) -> Result<Option<(Vec<u8>, u32)>, CoreError> {
    let f = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path) {
        Ok(f) => f, Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None), Err(e) => return Err(e.into()),
    };
    regular(&f, false)?;
    let mode = f.metadata()?.mode() & 0o777;
    let mut bytes = Vec::new(); f.take((STREAM_CAP + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > STREAM_CAP { return Err(CoreError::Invalid("config too large")); }
    Ok(Some((bytes, mode)))
}
fn replace(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CoreError> {
    if mode & !0o777 != 0 { return Err(CoreError::Invalid("invalid mode")); }
    let dir = path.parent().ok_or(CoreError::Invalid("missing parent"))?;
    let name = path.file_name().and_then(OsStr::to_str).ok_or(CoreError::Invalid("invalid filename"))?;
    let directory = File::open(dir)?;
    for n in 0..1000u32 {
        let tmp = dir.join(format!(".{name}.{}.{}.tmp", std::process::id(), n));
        let mut f = match OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&tmp) {
            Ok(f) => f, Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue, Err(e) => return Err(e.into()),
        };
        let res = (|| -> Result<(), CoreError> { f.write_all(bytes)?; f.sync_all()?; fs::rename(&tmp, path)?; directory.sync_all()?; Ok(()) })();
        if res.is_err() { let _ = fs::remove_file(&tmp); }
        return res;
    }
    Err(CoreError::Invalid("temporary name exhaustion"))
}
pub fn write_config_atomic(root: &Path, path: &Path, bytes: &[u8], mode: u32) -> Result<Option<Vec<u8>>, CoreError> {
    let path = rooted(root, path)?;
    let old = previous(&path)?;
    replace(&path, bytes, mode)?;
    Ok(old.map(|(data, _)| data))
}
pub fn write_then_scan<R: Runner>(root: &Path, runner: &R, path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let target = rooted(root, path)?;
    let old = previous(&target)?;
    let mode = old.as_ref().map_or(0o644, |(_, mode)| *mode);
    replace(&target, bytes, mode)?;
    struct Capture<'a, R> { runner: &'a R, findings: std::cell::RefCell<Option<String>> }
    impl<R: Runner> Runner for Capture<'_, R> {
        fn run(&self, prog: &'static str, args: &[String], input: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
            let output = self.runner.run(prog, args, input, timeout)?;
            if output.status.code() == Some(2) && output.status.signal().is_none() {
                let mut findings = output.stdout.clone(); findings.extend_from_slice(&output.stderr);
                *self.findings.borrow_mut() = Some(String::from_utf8_lossy(&findings).into_owned());
            }
            Ok(output)
        }
    }
    let capture = Capture { runner, findings: std::cell::RefCell::new(None) };
    let scan = scan_gate(&capture);
    if scan.is_ok() { return Ok(()); }
    match old {
        Some((data, mode)) => replace(&target, &data, mode)?,
        None => { fs::remove_file(&target)?; File::open(target.parent().ok_or(CoreError::Invalid("missing parent"))?)?.sync_all()?; }
    }
    match capture.findings.into_inner() { Some(findings) => Err(CoreError::ScanFailed(findings)), None => scan.map(|_| ()) }
}
pub fn history_append(root: &Path, entry: &serde_json::Value) -> Result<(), CoreError> {
    let mut line = serde_json::to_vec(entry)?;
    if line.len().checked_add(1).ok_or(CoreError::Invalid("history too large"))? > HISTORY_CAP { return Err(CoreError::Invalid("history too large")); }
    line.push(b'\n');
    let base = rooted(root, Path::new("/var/lib/avalonos"))?;
    secure_dir(&base, 0o755)?;
    let dir = base.join("software-center"); secure_dir(&dir, 0o700)?;
    let live = dir.join("history.jsonl");
    let backup = dir.join("history.1.jsonl");
    let directory = File::open(&dir)?;
    let mut f = OpenOptions::new().append(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&live)?;
    regular(&f, true)?;
    let metadata = f.metadata()?;
    let size = metadata.len();
    let line_size = u64::try_from(line.len()).map_err(|_| CoreError::Invalid("history too large"))?;
    if size.checked_add(line_size).ok_or(CoreError::Invalid("history too large"))? > HISTORY_ROTATE_BYTES {
        if metadata.mode() & 0o7777 != 0o600 { return Err(CoreError::Invalid("unsafe history mode")); }
        match fs::symlink_metadata(&backup) {
            Ok(meta) if meta.is_file() && meta.uid() == nix::unistd::geteuid().as_raw() => (),
            Ok(_) => return Err(CoreError::Invalid("unsafe history backup")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        f.sync_all()?;
        // P-L51 bounded undo index: undo and the history view read only the live
        // file. Rotated entries can no longer be undone: "History entry not found".
        fs::rename(&live, &backup)?;
        if let Err(e) = directory.sync_all() {
            // Best effort: preserve the original live name if rotation cannot finish.
            if fs::rename(&backup, &live).is_ok() { let _ = directory.sync_all(); }
            return Err(e.into());
        }
        f = match OpenOptions::new().append(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&live) {
            Ok(file) => file,
            Err(e) => {
                if matches!(fs::symlink_metadata(&live), Err(ref missing) if missing.kind() == io::ErrorKind::NotFound)
                    && fs::rename(&backup, &live).is_ok() { let _ = directory.sync_all(); }
                return Err(e.into());
            }
        };
        regular(&f, true)?;
    }
    f.write_all(&line)?; f.sync_all()?; directory.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn uid_parsing() {
        for bad in ["", "-1", "+1", " 1", "4294967295", "4294967296", "1x"] { assert!(parse_uid(bad).is_err()); }
        assert_eq!(parse_uid("4294967294").unwrap(), 4294967294);
    }
    #[test] fn request_limit_and_schema() {
        #[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] struct Request { x: u8 }
        assert_eq!(read_limited::<Request>(&b"{\"x\":1}"[..], 7).unwrap().x, 1);
        assert!(read_limited::<Request>(&b"{\"x\":1}"[..], 6).is_err());
        assert!(read_limited::<Request>(&b"{\"x\":1,\"y\":2}"[..], 30).is_err());
    }
    struct Fake;
    impl Runner for Fake { fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> { Ok(Output { status: std::process::ExitStatus::from_raw(2 << 8), stdout: b"bad config".to_vec(), stderr: vec![] }) } }
    struct ScanStatus(i32);
    impl Runner for ScanStatus {
        fn run(&self, prog: &'static str, args: &[String], stdin: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
            assert_eq!(prog, SCAN); assert!(args.is_empty()); assert!(stdin.is_none()); assert_eq!(timeout, Duration::from_secs(120));
            Ok(Output { status: std::process::ExitStatus::from_raw(self.0), stdout: vec![], stderr: vec![] })
        }
    }
    #[test] fn scan_gate_classifies_exit_status() {
        assert_eq!(scan_gate(&ScanStatus(0)).unwrap(), ScanVerdict::Pass);
        assert_eq!(scan_gate(&ScanStatus(1 << 8)).unwrap(), ScanVerdict::Warn);
        for status in [2 << 8, 127 << 8, 9] {
            assert!(matches!(scan_gate(&ScanStatus(status)), Err(CoreError::ScanError)));
        }
    }
    #[test] fn scan_warning_keeps_written_config() {
        let d = tempfile::tempdir().unwrap(); let path = Path::new("/config");
        assert!(write_then_scan(d.path(), &ScanStatus(1 << 8), path, b"new").is_ok());
        assert_eq!(fs::read(d.path().join("config")).unwrap(), b"new");
    }
    #[test] fn scan_rollback() {
        let d = tempfile::tempdir().unwrap(); let path = Path::new("/config");
        fs::write(d.path().join("config"), b"old").unwrap();
        assert!(matches!(write_then_scan(d.path(), &Fake, path, b"new"), Err(CoreError::ScanFailed(s)) if s == "bad config"));
        assert_eq!(fs::read(d.path().join("config")).unwrap(), b"old");
        fs::remove_file(d.path().join("config")).unwrap();
        assert!(write_then_scan(d.path(), &Fake, path, b"new").is_err()); assert!(!d.path().join("config").exists());
    }
    #[test] fn scan_rollback_on_fatal_exit_and_signal() {
        for status in [3 << 8, 127 << 8, 9] {
            let d = tempfile::tempdir().unwrap(); let path = Path::new("/config");
            fs::write(d.path().join("config"), b"old").unwrap();
            assert!(matches!(write_then_scan(d.path(), &ScanStatus(status), path, b"new"), Err(CoreError::ScanError)));
            assert_eq!(fs::read(d.path().join("config")).unwrap(), b"old");
            fs::remove_file(d.path().join("config")).unwrap();
            assert!(matches!(write_then_scan(d.path(), &ScanStatus(status), path, b"new"), Err(CoreError::ScanError)));
            assert!(!d.path().join("config").exists());
        }
    }
    #[test] fn history() {
        let d = tempfile::tempdir().unwrap(); fs::create_dir_all(d.path().join("var/lib/avalonos")).unwrap();
        history_append(d.path(), &serde_json::json!({"a": 1})).unwrap(); history_append(d.path(), &serde_json::json!({"b": 2})).unwrap();
        assert_eq!(fs::read_to_string(d.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap(), "{\"a\":1}\n{\"b\":2}\n");
        assert!(history_append(d.path(), &serde_json::json!("x".repeat(HISTORY_CAP))).is_err());
    }
    #[test] fn history_rotation_keeps_one_private_generation() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("var/lib/avalonos")).unwrap();
        let dir = d.path().join("var/lib/avalonos/software-center");
        let live = dir.join("history.jsonl");
        let backup = dir.join("history.1.jsonl");
        history_append(d.path(), &serde_json::json!({"first": 1})).unwrap();
        assert!(!backup.exists());
        assert_eq!(fs::metadata(&live).unwrap().mode() & 0o777, 0o600);

        // Leave exactly enough room for one line; the next append must rotate.
        let f = OpenOptions::new().write(true).open(&live).unwrap();
        f.set_len(HISTORY_ROTATE_BYTES - 2).unwrap();
        history_append(d.path(), &serde_json::json!(0)).unwrap();
        assert_eq!(fs::metadata(&live).unwrap().len(), HISTORY_ROTATE_BYTES);
        assert!(!backup.exists());
        history_append(d.path(), &serde_json::json!({"second": 2})).unwrap();
        let old = fs::read(&backup).unwrap();
        assert_eq!(old.len() as u64, HISTORY_ROTATE_BYTES);
        assert!(old.starts_with(b"{\"first\":1}\n"));
        assert!(old.ends_with(b"0\n"));
        assert_eq!(fs::read(&live).unwrap(), b"{\"second\":2}\n");
        assert_eq!(fs::metadata(&backup).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&live).unwrap().mode() & 0o777, 0o600);

        OpenOptions::new().write(true).open(&live).unwrap().set_len(HISTORY_ROTATE_BYTES).unwrap();
        history_append(d.path(), &serde_json::json!({"third": 3})).unwrap();
        let old = fs::read(&backup).unwrap();
        assert_eq!(old.len() as u64, HISTORY_ROTATE_BYTES);
        assert!(old.starts_with(b"{\"second\":2}\n"));
        assert_eq!(fs::read(&live).unwrap(), b"{\"third\":3}\n");
        assert!(fs::metadata(&live).unwrap().len() <= HISTORY_ROTATE_BYTES + HISTORY_CAP as u64);
        assert_eq!(fs::metadata(&backup).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&live).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }
    #[test] fn history_rotation_refuses_symlink_backup() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("var/lib/avalonos")).unwrap();
        history_append(d.path(), &serde_json::json!("original")).unwrap();
        let dir = d.path().join("var/lib/avalonos/software-center");
        let live = dir.join("history.jsonl");
        OpenOptions::new().write(true).open(&live).unwrap().set_len(HISTORY_ROTATE_BYTES).unwrap();
        let before = fs::read(&live).unwrap();
        std::os::unix::fs::symlink("elsewhere", dir.join("history.1.jsonl")).unwrap();
        assert!(history_append(d.path(), &serde_json::json!("new")).is_err());
        assert_eq!(fs::read(&live).unwrap(), before);
        assert!(fs::symlink_metadata(dir.join("history.1.jsonl")).unwrap().file_type().is_symlink());
    }
    #[test] fn lock_exclusion() {
        let d = tempfile::tempdir().unwrap(); fs::create_dir(d.path().join("run")).unwrap();
        let lock = HelperLock::acquire_for(d.path(), Duration::from_millis(20)).unwrap();
        assert!(matches!(HelperLock::acquire_for(d.path(), Duration::from_millis(20)), Err(CoreError::Timeout)));
        drop(lock); assert!(HelperLock::acquire_for(d.path(), Duration::from_millis(20)).is_ok());
    }
}
