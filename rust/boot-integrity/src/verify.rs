use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LIMIT: usize = 1024 * 1024;

pub(crate) struct Output { code: Option<i32>, stdout: Vec<u8>, stderr: Vec<u8> }
pub(crate) trait Runner { fn run(&self, program: &str, args: &[&str]) -> io::Result<Output>; }
pub struct SystemRunner;

fn invalid(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<Output> {
        let mut child = Command::new(program).args(args).env_clear()
            .env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let (tx, rx) = mpsc::channel();
        let stdout = child.stdout.take().ok_or_else(|| invalid("missing stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| invalid("missing stderr"))?;
        for (id, mut pipe) in [(0, Box::new(stdout) as Box<dyn Read + Send>), (1, Box::new(stderr) as Box<dyn Read + Send>)] {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut data = Vec::new();
                let result = (&mut pipe).take((LIMIT + 1) as u64).read_to_end(&mut data)
                    .and_then(|_| if data.len() > LIMIT { Err(invalid("command output too large")) } else { Ok(data) });
                let _ = tx.send((id, result));
            });
        }
        drop(tx);
        let start = Instant::now();
        let mut parts: [Option<Vec<u8>>; 2] = [None, None];
        let mut status = None;
        let result = 'outer: loop {
            while let Ok((id, data)) = rx.try_recv() {
                match data { Ok(bytes) => parts[id] = Some(bytes), Err(e) => break 'outer Err(e) }
            }
            if status.is_none() {
                match child.try_wait() { Ok(s) => status = s, Err(e) => break Err(e) }
            }
            if parts.iter().filter_map(Option::as_ref).map(Vec::len).sum::<usize>() > LIMIT { break Err(invalid("command output too large")); }
            if status.is_some() && parts.iter().all(Option::is_some) {
                break Ok(Output { code: status.and_then(|s| s.code()), stdout: parts[0].take().unwrap_or_default(), stderr: parts[1].take().unwrap_or_default() });
            }
            if start.elapsed() >= Duration::from_secs(60) { break Err(io::Error::new(io::ErrorKind::TimedOut, "command timeout")); }
            thread::sleep(Duration::from_millis(10));
        };
        if result.is_err() { let _ = child.kill(); let _ = child.wait(); }
        result
    }
}

fn path(root: &Path, absolute: &str) -> PathBuf { root.join(absolute.trim_start_matches('/')) }
fn read_file(root: &Path, name: &str) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(path(root, name))?;
    if !file.metadata()?.is_file() { return Err(invalid("not a regular file")); }
    let mut bytes = Vec::new();
    file.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT { return Err(invalid("file too large")); }
    Ok(bytes)
}
fn exists(root: &Path, name: &str) -> io::Result<bool> {
    match fs::symlink_metadata(path(root, name)) {
        Ok(_) => Ok(true), Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false), Err(e) => Err(e),
    }
}
fn rpm(runner: &impl Runner) -> Result<&'static str, &'static str> {
    let out = runner.run("/usr/bin/rpm", boot_integrity::rpm::PACKAGES).map_err(|_| "rpm verification could not run")?;
    boot_integrity::rpm::classify(out.code, &out.stdout, &out.stderr)
}
fn akmods_gid(root: &Path) -> io::Result<Option<u32>> {
    let bytes = read_file(root, "/etc/group")?;
    let data = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid group file"))?;
    let mut found = None;
    for line in data.lines() {
        let mut fields = line.split(':');
        if fields.next() != Some("akmods") { continue; }
        let _password = fields.next().ok_or_else(|| invalid("invalid akmods group"))?;
        let gid = fields.next().ok_or_else(|| invalid("invalid akmods group"))?
            .parse::<u32>().map_err(|_| invalid("invalid akmods group"))?;
        if fields.next().is_none() || fields.next().is_some() || found.replace(gid).is_some() { return Err(invalid("invalid akmods group")); }
    }
    Ok(found)
}
fn check_akmods(path: &Path, lookup: impl FnOnce() -> io::Result<Option<u32>>) -> Result<&'static str, &'static str> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("pass"),
        Err(_) => return Err("akmods tmp metadata unreadable"),
    };
    if meta.file_type().is_symlink() { return Err("akmods tmp is a symlink"); }
    if !meta.file_type().is_dir() { return Err("akmods tmp is not a directory"); }
    check_akmods_attributes(meta.uid(), meta.gid(), meta.mode(), lookup)
}
fn check_akmods_attributes(uid: u32, gid: u32, mode: u32, lookup: impl FnOnce() -> io::Result<Option<u32>>) -> Result<&'static str, &'static str> {
    if uid != 0 { return Err("akmods tmp owner is not root"); }
    if mode & 0o7777 != 0o1770 { return Err("akmods tmp mode is not 1770"); }
    if gid != 0 && Some(gid) != lookup().map_err(|_| "akmods group lookup failed")? {
        return Err("akmods tmp group is not root or akmods");
    }
    Ok("pass")
}
fn check_autoupdate_attributes(uid: u32, gid: u32, target: &Path) -> Result<&'static str, &'static str> {
    if uid != 0 || gid != 0 { return Err("autoupdate link owner is not root"); }
    if target.as_os_str() != Path::new("/usr/share/avalonos/autoupdate/security.conf").as_os_str() &&
        target.as_os_str() != Path::new("/usr/share/avalonos/autoupdate/all.conf").as_os_str() {
        return Err("autoupdate link target is not allowed");
    }
    Ok("pass")
}
fn check_autoupdate_link(path: &Path) -> Result<&'static str, &'static str> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("pass"),
        Err(_) => return Err("autoupdate link metadata unreadable"),
    };
    if !meta.file_type().is_symlink() { return Err("autoupdate config is not a symlink"); }
    if meta.uid() != 0 || meta.gid() != 0 { return Err("autoupdate link owner is not root"); }
    let target = fs::read_link(path).map_err(|_| "autoupdate link target is not allowed")?;
    check_autoupdate_attributes(meta.uid(), meta.gid(), &target)
}
fn dnf_config(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else { return false };
    let mut main = false;
    let mut gpg = None;
    let mut weak = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') { continue; }
        if line.starts_with('[') && line.ends_with(']') { main = line == "[main]"; continue; }
        if main {
            if let Some((key, value)) = line.split_once('=') {
                match key.trim() { "gpgcheck" => gpg = Some(value.trim() == "1"), "install_weak_deps" => weak = Some(value.trim() == "0"), _ => {} }
            }
        }
    }
    gpg == Some(true) && weak == Some(true)
}
fn root_password(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else { return false };
    let mut roots = text.lines().filter_map(|line| line.strip_prefix("root:"));
    match (roots.next(), roots.next()) {
        (Some(record), None) => record.split_once(':').is_some_and(|(password, _)| !password.is_empty()),
        _ => false,
    }
}
fn marker(root: &Path) -> bool {
    marker_with_uid(root, 0)
}
fn marker_with_uid(root: &Path, uid: u32) -> bool {
    boot_integrity::marker::check(root, uid)
}

fn baseline(root: &Path, runner: &impl Runner) -> Result<&'static str, &'static str> {
    let out = runner.run("/usr/libexec/avalonos/boot-baseline", &["verify"]).map_err(|_| "boot baseline verification could not run")?;
    let uid = if cfg!(test) && root != Path::new("/") { nix::unistd::getuid().as_raw() } else { 0 };
    let dir = match boot_integrity::private_dir(root, Path::new("var/lib/avalonos"), uid) {
        Ok(dir) => Some(dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err("cannot inspect boot baseline state"),
    };
    let present = |name| -> io::Result<bool> { match &dir { Some(dir) => boot_integrity::exists_at(dir, name), None => Ok(false) } };
    for name in ["boot-baseline.alarm", "boot-baseline.unreconciled"] {
        if present(name).map_err(|_| "cannot inspect boot baseline state")? { return Err("boot baseline alarm or unreconciled state present"); }
    }
    let missing = !present("boot-baseline.v1").map_err(|_| "cannot inspect boot baseline")?;
    let ready = present("user-ready").map_err(|_| "cannot inspect user-ready marker")?;
    if !matches!(out.code, Some(0 | 1)) { return Err("boot baseline verification failed to run correctly"); }
    if missing { if !ready { Ok("pending") } else { Err("boot baseline missing") } }
    else if out.code == Some(0) { Ok("pass") } else { Err("boot baseline verification failed") }
}

pub(crate) fn classify_scan(code: Option<i32>) -> Result<&'static str, &'static str> {
    match code {
        Some(0) => Ok("pass"),
        Some(1) => Ok("warn"),
        _ => Err("dnf config scan failed"),
    }
}

pub(crate) fn scan(runner: &impl Runner) -> Result<&'static str, &'static str> {
    let out = runner.run("/usr/libexec/avalonos/dnf-config-scan", &[])
        .map_err(|_| "dnf config scan could not run")?;
    classify_scan(out.code)
}

pub(crate) fn run(root: &Path, runner: &impl Runner) -> io::Result<()> {
    let mut reasons = Vec::new();
    let mut checks = Vec::new();
    macro_rules! check { ($name:expr, $result:expr) => { match $result {
        Ok(state) => checks.push(($name, state)), Err(reason) => { checks.push(($name, "fail")); reasons.push(reason); }
    } }; }
    check!("rpm", rpm(runner));
    check!("akmods_tmp", check_akmods(&path(root, "/var/cache/akmods/tmp"), || akmods_gid(root)));
    check!("autoupdate_link", check_autoupdate_link(&path(root, "/etc/dnf/automatic.conf.d/50-avalonos-autoupdate.conf")));
    check!("dnf_scan", scan(runner));
    check!("dnf_config", if read_file(root, "/etc/dnf/dnf.conf").is_ok_and(|b| dnf_config(&b)) { Ok("pass") } else { Err("dnf.conf required settings missing or invalid") });
    check!("sshd", match exists(root, "/usr/sbin/sshd") { Ok(false) => Ok("pass"), _ => Err("sshd present or cannot be inspected") });
    check!("root_password", if read_file(root, "/etc/shadow").is_ok_and(|b| root_password(&b)) { Ok("pass") } else { Err("root password field empty or unreadable") });
    check!("hardening_marker", if marker(root) { Ok("pass") } else { Err("hardening marker missing or invalid") });
    check!("boot_baseline", baseline(root, runner));
    let uid = if cfg!(test) && root != Path::new("/") { nix::unistd::getuid().as_raw() } else { 0 };
    let dir = boot_integrity::private_dir(root, Path::new("run/avalonos"), uid)?;
    let metadata = (|| -> io::Result<(String, u64)> {
        let bytes = read_file(root, "/proc/sys/kernel/random/boot_id")?;
        let id = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid boot id"))?.trim();
        if id.len() != 36 || !id.bytes().enumerate().all(|(i, b)| if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() }) { return Err(invalid("invalid boot id")); }
        let time = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| invalid("invalid system time"))?.as_secs();
        Ok((id.to_owned(), time))
    })();
    if metadata.is_err() { reasons.push("boot identity or time unavailable"); }
    if reasons.is_empty() {
        let (id, time) = metadata?;
        let entries = checks.iter().map(|(name, state)| format!("\"{name}\":\"{state}\"")).collect::<Vec<_>>().join(",");
        let json = format!("{{\"boot_id\":\"{id}\",\"time\":{time},\"checks\":{{{entries}}}}}\n");
        boot_integrity::atomic_write_at(&dir, "hardening.verified", json.as_bytes())
    } else {
        boot_integrity::atomic_write_at(&dir, "hardening.failed", format!("{}\n", reasons.join("\n")).as_bytes())?;
        Err(invalid("one or more checks failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Fake { replies: RefCell<Vec<Output>>, calls: RefCell<Vec<String>> }
    impl Runner for Fake {
        fn run(&self, program: &str, _args: &[&str]) -> io::Result<Output> {
            self.calls.borrow_mut().push(program.to_owned());
            Ok(self.replies.borrow_mut().remove(0))
        }
    }
    fn output(code: Option<i32>, text: &str) -> Output { Output { code, stdout: text.as_bytes().to_vec(), stderr: vec![] } }
    fn fake(replies: Vec<Output>) -> Fake { Fake { replies: RefCell::new(replies), calls: RefCell::new(Vec::new()) } }
    fn put(root: &Path, name: &str, data: &[u8]) {
        let p = path(root, name);
        fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        fs::write(p, data).expect("write");
    }
    #[test]
    fn akmods_directory_and_attribute_policy() {
        let d = tempfile::tempdir().expect("temp");
        let p = d.path().join("tmp");
        assert_eq!(check_akmods(&p, || panic!("absent")), Ok("pass"));
        fs::create_dir(&p).expect("mkdir");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o1770)).expect("mode");
        if fs::metadata(&p).expect("metadata").uid() == 0 && fs::metadata(&p).expect("metadata").gid() == 0 {
            assert_eq!(check_akmods(&p, || panic!("root group")), Ok("pass"));
        }
        symlink(&p, d.path().join("link")).expect("link");
        assert_eq!(check_akmods(&d.path().join("link"), || Ok(None)), Err("akmods tmp is a symlink"));
        fs::write(d.path().join("file"), b"").expect("file");
        assert_eq!(check_akmods(&d.path().join("file"), || Ok(None)), Err("akmods tmp is not a directory"));
        assert_eq!(check_akmods_attributes(0, 0, 0o1770, || Ok(None)), Ok("pass"));
        assert_eq!(check_akmods_attributes(0, 42, 0o1770, || Ok(Some(42))), Ok("pass"));
        assert!(check_akmods_attributes(0, 42, 0o1770, || Ok(None)).is_err());
        assert!(check_akmods_attributes(0, 43, 0o1770, || Ok(Some(42))).is_err());
        assert!(check_akmods_attributes(1, 0, 0o1770, || Ok(None)).is_err());
        for mode in [0o1777, 0o0770] { assert!(check_akmods_attributes(0, 0, mode, || Ok(None)).is_err()); }
        assert!(check_akmods_attributes(0, 42, 0o1770, || Err(invalid("failure"))).is_err());
        let group = d.path().join("etc/group");
        fs::create_dir_all(group.parent().expect("parent")).expect("mkdir");
        fs::write(&group, "root:x:0:\nakmods:x:42:user\n").expect("group");
        assert_eq!(akmods_gid(d.path()).expect("lookup"), Some(42));
        fs::write(&group, "root:x:0:\n").expect("group");
        assert_eq!(akmods_gid(d.path()).expect("lookup"), None);
        fs::write(&group, "akmods:x:nope:\n").expect("group");
        assert!(akmods_gid(d.path()).is_err());
        fs::write(&group, vec![b'x'; LIMIT + 1]).expect("oversize");
        assert!(akmods_gid(d.path()).is_err());
        fs::remove_file(&group).expect("remove");
        symlink("missing", &group).expect("symlink");
        assert!(akmods_gid(d.path()).is_err());
    }
    #[test]
    fn autoupdate_link_policy() {
        let d = tempfile::tempdir().expect("temp");
        let p = d.path().join("link");
        assert_eq!(check_autoupdate_link(&p), Ok("pass"));
        for target in ["/usr/share/avalonos/autoupdate/security.conf", "/usr/share/avalonos/autoupdate/all.conf"] {
            symlink(target, &p).expect("link");
            assert_eq!(check_autoupdate_attributes(0, 0, Path::new(target)), Ok("pass"));
            if fs::symlink_metadata(&p).expect("metadata").uid() == 0 && fs::symlink_metadata(&p).expect("metadata").gid() == 0 { assert_eq!(check_autoupdate_link(&p), Ok("pass")); }
            fs::remove_file(&p).expect("remove");
        }
        for target in ["/tmp/other", "security.conf", "/usr/share/avalonos/autoupdate/../autoupdate/all.conf"] {
            symlink(target, &p).expect("link");
            assert!(check_autoupdate_attributes(0, 0, &fs::read_link(&p).expect("target")).is_err());
            assert!(check_autoupdate_link(&p).is_err());
            fs::remove_file(&p).expect("remove");
        }
        fs::write(&p, b"").expect("file");
        assert_eq!(check_autoupdate_link(&p), Err("autoupdate config is not a symlink"));
        fs::remove_file(&p).expect("remove");
        fs::create_dir(&p).expect("dir");
        assert_eq!(check_autoupdate_link(&p), Err("autoupdate config is not a symlink"));
        for (uid, gid) in [(1, 0), (0, 1)] { assert_eq!(check_autoupdate_attributes(uid, gid, Path::new("/usr/share/avalonos/autoupdate/all.conf")), Err("autoupdate link owner is not root")); }
    }
    #[test]
    fn rpm_uses_shared_classifier() {
        for (code, text) in [(Some(0), ""), (Some(1), "S.5......  c /etc/example\n"), (Some(1), "S.5......  c /etc/pam.d/avalonos-rebaseline\n"), (Some(1), "missing /file\n")] {
            assert_eq!(rpm(&fake(vec![output(code, text)])), boot_integrity::rpm::classify(code, text.as_bytes(), b""));
        }
    }
    #[test]
    fn scan_classifies_exit_status() {
        assert_eq!(classify_scan(Some(0)), Ok("pass"));
        assert_eq!(classify_scan(Some(1)), Ok("warn"));
        assert!(classify_scan(Some(2)).is_err());
        assert!(classify_scan(None).is_err());
    }
    #[test]
    fn rpm_classifies_only_config_differences_as_warnings() {
        assert_eq!(rpm(&fake(vec![output(Some(1), "S.5......  c /etc/example\n")])), Ok("warn"));
        assert!(rpm(&fake(vec![output(Some(1), "missing     /usr/bin/example\n")])).is_err());
        assert!(rpm(&fake(vec![output(Some(1), "S.5......    /usr/bin/example\n")])).is_err());
        assert!(rpm(&fake(vec![output(Some(1), "")])).is_err());
    }
    #[test]
    fn parses_required_config_and_shadow() {
        assert!(dnf_config(b"[main]\ngpgcheck=1\ninstall_weak_deps=0\n"));
        assert!(!dnf_config(b"[main]\ngpgcheck=1\ninstall_weak_deps=0\ngpgcheck=0\n"));
        assert!(!dnf_config(b"[other]\ngpgcheck=1\ninstall_weak_deps=0\n"));
        assert!(root_password(b"root:!:1:2\n"));
        assert!(!root_password(b"root::1:2\n"));
        assert!(!root_password(b"root:!:1\nroot:!:1\n"));
    }
    #[test]
    fn baseline_pending_and_alarm_fail_closed() {
        let d = tempfile::tempdir().expect("temp");
        assert_eq!(baseline(d.path(), &fake(vec![output(Some(1), "")])), Ok("pending"));
        assert!(baseline(d.path(), &fake(vec![output(None, "")])).is_err());
        put(d.path(), "/var/lib/avalonos/user-ready", b"yes");
        assert!(baseline(d.path(), &fake(vec![output(Some(1), "")])).is_err());
        put(d.path(), "/var/lib/avalonos/boot-baseline.v1", b"baseline");
        assert_eq!(baseline(d.path(), &fake(vec![output(Some(0), "")])), Ok("pass"));
        put(d.path(), "/var/lib/avalonos/boot-baseline.unreconciled", b"alarm");
        assert!(baseline(d.path(), &fake(vec![output(Some(0), "")])).is_err());
    }
    #[test]
    fn failure_writes_reasons_and_runs_in_order() {
        let d = tempfile::tempdir().expect("temp");
        put(d.path(), "/etc/dnf/dnf.conf", b"[main]\ngpgcheck=1\ninstall_weak_deps=0\n");
        put(d.path(), "/etc/shadow", b"root::1:2\n");
        put(d.path(), "/proc/sys/kernel/random/boot_id", b"01234567-89ab-cdef-0123-456789abcdef\n");
        fs::create_dir_all(path(d.path(), "/run/avalonos")).expect("mkdir");
        let runner = fake(vec![output(Some(0), ""), output(Some(1), ""), output(Some(1), "")]);
        assert!(run(d.path(), &runner).is_err());
        assert_eq!(*runner.calls.borrow(), vec!["/usr/bin/rpm", "/usr/libexec/avalonos/dnf-config-scan", "/usr/libexec/avalonos/boot-baseline"]);
        let failed = path(d.path(), "/run/avalonos/hardening.failed");
        assert!(fs::read_to_string(&failed).expect("read").contains("root password field"));
        assert_eq!(fs::metadata(failed).expect("metadata").permissions().mode() & 0o777, 0o600);
        assert!(!path(d.path(), "/run/avalonos/hardening.verified").exists());
    }
    #[test]
    fn success_writes_verified_token_when_running_as_root() {
        let d = tempfile::tempdir().expect("temp");
        if fs::metadata(d.path()).expect("metadata").uid() != 0 { return; }
        put(d.path(), "/etc/dnf/dnf.conf", b"[main]\ngpgcheck=1\ninstall_weak_deps=0\n");
        put(d.path(), "/etc/shadow", b"root:!:1:2\n");
        put(d.path(), "/proc/sys/kernel/random/boot_id", b"01234567-89ab-cdef-0123-456789abcdef\n");
        put(d.path(), "/var/lib/avalonos/hardening.ok", boot_integrity::marker::render(1).as_bytes());
        fs::set_permissions(path(d.path(), "/var/lib/avalonos/hardening.ok"), fs::Permissions::from_mode(0o600)).expect("mode");
        fs::create_dir_all(path(d.path(), "/run/avalonos")).expect("mkdir");
        let runner = fake(vec![output(Some(0), ""), output(Some(0), ""), output(Some(0), "")]);
        run(d.path(), &runner).expect("verify");
        let token = fs::read_to_string(path(d.path(), "/run/avalonos/hardening.verified")).expect("token");
        assert!(token.contains("\"boot_baseline\":\"pending\""));
    }
    #[test]
    fn written_marker_passes_checks_and_rejects_tampering() {
        let d = tempfile::tempdir().expect("temp");
        let dir = path(d.path(), "/var/lib/avalonos");
        fs::create_dir_all(&dir).expect("mkdir");
        boot_integrity::atomic_write_at(&std::fs::File::open(&dir).expect("dir"), "hardening.ok", boot_integrity::marker::render(1).as_bytes()).expect("write marker");
        let uid = fs::metadata(&dir).expect("metadata").uid();
        assert!(marker_with_uid(d.path(), uid));
        let p = dir.join("hardening.ok");
        fs::write(&p, b"invalid").expect("tamper");
        assert!(!marker_with_uid(d.path(), uid));
        fs::write(&p, boot_integrity::marker::render(1)).expect("restore");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).expect("mode");
        assert!(!marker_with_uid(d.path(), uid));
        fs::remove_file(&p).expect("remove");
        symlink("elsewhere", &p).expect("symlink");
        assert!(!marker_with_uid(d.path(), uid));
    }
    #[test]
    fn file_reads_reject_symlinks_and_oversize() {
        let d = tempfile::tempdir().expect("temp");
        put(d.path(), "/file", &vec![b'x'; LIMIT + 1]);
        assert!(read_file(d.path(), "/file").is_err());
        symlink(path(d.path(), "/file"), path(d.path(), "/link")).expect("link");
        assert!(read_file(d.path(), "/link").is_err());
    }
}
