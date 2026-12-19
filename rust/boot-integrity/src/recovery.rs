//! Display helpers for boot recovery. Inventory discovery and authorization must
//! be performed by the caller before these values can be accepted.
use boot_integrity::Entry;

/// Remove terminal controls and Unicode bidirectional formatting characters.
pub fn display_safe(value: &str) -> String {
    value.chars().filter(|c| {
        !c.is_control() && !matches!(*c, '\u{061c}' | '\u{200e}' | '\u{200f}' |
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
    }).collect()
}

fn describe(entry: Option<&Entry>) -> String {
    match entry {
        Some(entry) => format!("{} ({} bytes)", display_safe(&entry.digest).chars().take(12).collect::<String>(), entry.size),
        None => "missing".to_owned(),
    }
}

/// Format a single changed path for direct terminal output, with no pager.
pub fn format_diff(path: &str, old: Option<&Entry>, new: Option<&Entry>, owner: &str) -> String {
    format!("{} [FAIL] old: {}; new: {}; rpm: {}", display_safe(path),
        describe(old), describe(new), display_safe(owner))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_terminal_and_bidi_controls() {
        assert_eq!(display_safe("a\x1b[31m\u{202e}b\u{2066}c\n"), "a[31mbc");
    }

    #[test]
    fn controls_and_bidi_are_removed() {
        let input = "a\x1b[31m\x00\x7f\u{0085}\r\n\u{061c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}z";
        assert_eq!(display_safe(input), "a[31mz");
    }
    #[test]
    fn diagnostics_are_bounded_and_sanitized() {
        let stdout = format!("{}\n{}", "x".repeat(600), "bad\x1b\u{202e}\n".repeat(50));
        let report = diagnostic_report(Some(1), stdout.as_bytes(), b"err\x1b\n", Ok(vec!["reason".into()]));
        assert_eq!(report.len(), 40);
        assert_eq!(report.last().map(String::as_str), Some(TRUNCATED));
        assert!(report.iter().all(|line| line.chars().count() <= 512 && line.chars().all(|c| !c.is_control() && c != '\u{202e}')));
        let short = diagnostic_report(Some(1), b"S.5......  c /file\n", b"error\r\n", Ok(vec!["failure".into()]));
        assert!(short.iter().any(|line| line == "RPM stderr: error"));
        assert!(short.iter().any(|line| line == "failure"));
    }
    #[test]
    fn pre_user_only_offers_bounded_actions() {
        use std::io::Cursor;
        for (input, expected) in [("x\nr\n", PreUserAction::Reboot), ("p\n", PreUserAction::PowerOff), ("", PreUserAction::Exit), ("x\nx\nx\nr\n", PreUserAction::Exit), ("shell\n", PreUserAction::Exit), ("\u{3}\n", PreUserAction::Exit)] {
            let mut out = Vec::new();
            assert_eq!(pre_user_prompt(&mut Cursor::new(input), &mut out).expect("prompt"), expected);
            let screen = String::from_utf8(out).expect("utf8");
            assert!(screen.contains("No local administrator account"));
            assert!(screen.contains("[r] Reboot / [p] Power off"));
            assert!(!screen.contains("sulogin"));
        }
        let mut out = Vec::new();
        assert_eq!(pre_user_prompt(&mut Cursor::new("x".repeat(100)), &mut out).expect("prompt"), PreUserAction::Exit);
    }
    #[test]
    fn formats_changes_and_missing_files_safely() {
        let old = Entry { digest: "a".repeat(64), size: 42 };
        let new = Entry { digest: "b".repeat(64), size: 99 };
        assert_eq!(format_diff("/boot/x\u{202e}", Some(&old), Some(&new), "pkg\x1b"),
            "/boot/x [FAIL] old: aaaaaaaaaaaa (42 bytes); new: bbbbbbbbbbbb (99 bytes); rpm: pkg");
        assert!(format_diff("/boot/x", Some(&old), None, "unknown").contains("new: missing"));
    }
}

#[cfg(test)]
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use nix::unistd::{Group, User};
use zeroize::{Zeroize, Zeroizing};

// Keep inventory, serialization and locking identical to boot-baseline.
mod baseline {
    include!("baseline.rs");

    fn missing_listing(now: &Snapshot, mut owner: impl FnMut(&str) -> io::Result<String>) -> io::Result<Vec<String>> {
        let mut lines = vec!["No boot baseline is recorded (upgrade from 0.3.x or an interrupted migration). These boot files will be recorded:".to_owned()];
        for (path, entry) in &now.record.files {
            lines.push(super::format_diff(path, None, Some(entry), &owner(path)?));
        }
        lines.push(format!("Default kernel: {}", super::display_safe(&now.record.default)));
        lines.push(format!("GRUB saved entry: {}", super::display_safe(&now.saved)));
        lines.push(format!("GRUB next entry: {}", super::display_safe(&now.next)));
        Ok(lines)
    }

    pub fn repair_marker(root: &Path) -> io::Result<()> {
        let dir = at(root, "/var/lib/avalonos");
        let runtime = at(root, "/run/avalonos");
        let dir = private_dir(root, &dir)?; let runtime = private_dir(root, &runtime)?;
        let _guard = lock(&runtime)?;
        super::repair_migration_marker_at(&dir, if cfg!(test) && root != Path::new("/") { nix::unistd::getuid().as_raw() } else { 0 }, || super::command("/usr/libexec/avalonos/dnf-config-scan", &[]).map(|result| result.0))
    }

    pub fn review_and_accept(root: &Path, offline: bool) -> io::Result<()> {
        let dir = at(root, "/var/lib/avalonos");
        let runtime = at(root, "/run/avalonos");
        let dir = private_dir(root, &dir)?; let runtime = private_dir(root, &runtime)?;
        let _guard = lock(&runtime)?;
        let old = load(&dir)?;
        let now = snapshot(root)?;
        let paths = if let Some(old) = &old {
            let paths = old.record.changed_paths(&now.record);
            for path in &paths {
                let owner = super::owner(path)?;
                println!("{}", super::format_diff(path, old.record.files.get(path), now.record.files.get(path), &owner));
            }
            if old.record.default != now.record.default {
                println!("Default kernel: {} -> {}", super::display_safe(&old.record.default), super::display_safe(&now.record.default));
            }
            if old.saved != now.saved {
                println!("GRUB saved entry: {} -> {}", super::display_safe(&old.saved), super::display_safe(&now.saved));
            }
            paths
        } else {
            for line in missing_listing(&now, super::owner)? { println!("{line}"); }
            now.record.files.keys().cloned().collect()
        };
        match open_state(&dir, "boot-baseline.log", 4 * 1024 * 1024) {
            Ok(data) => if let Some(line) = String::from_utf8_lossy(&data).lines().last() {
                println!("Last baseline event: {}", super::display_safe(line));
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        if offline {
            if super::input("Type REBASELINE to accept: ", 64)? != "REBASELINE" { return Err(bad("acceptance cancelled")); }
        } else {
            if super::input("Accept the current boot files as the new baseline? [y/N] ", 16)? != "y" { return Err(bad("acceptance cancelled")); }
            super::authenticate()?;
        }
        // Recheck the snapshot after authorization; never accept unseen changes.
        let current = snapshot(root)?;
        if encode(&current)? != encode(&now)? { return Err(bad("boot files changed during review; retry")); }
        super::repair_migration_marker_at(&dir, if cfg!(test) && root != Path::new("/") { nix::unistd::getuid().as_raw() } else { 0 }, || super::command("/usr/libexec/avalonos/dnf-config-scan", &[]).map(|result| result.0))?;
        atomic_write(&dir, "boot-baseline.unreconciled", b"rebaseline in progress\n")?;
        if let Some(old) = &old { atomic_write(&dir, "boot-baseline.prev", &encode(old)?)?; }
        atomic_write(&dir, BASE, &encode(&current)?)?;
        log(&dir, "rebaselined", &paths)?;
        super::command_ok("/usr/bin/logger", &["-t", "avalonos-boot-baseline", "-p", "auth.notice", "boot baseline rebaselined"])?;
        for marker in ["boot-baseline.alarm", "boot-baseline.unreconciled"] {
            boot_integrity::remove_at(&dir, marker)?
        }
        dir.sync_all()?;
        Ok(())
    }

    #[cfg(test)]
    mod recovery_listing_tests {
        use super::*;
        #[test]
        fn missing_baseline_lists_every_snapshot_path() {
            let d = tempfile::tempdir().expect("tempdir");
            let boot = d.path().join("boot");
            fs::create_dir_all(&boot).expect("boot");
            fs::write(boot.join("vmlinuz-1"), b"kernel").expect("kernel");
            fs::write(boot.join("initramfs-1.img"), b"initramfs").expect("initramfs");
            let now = snapshot(d.path()).expect("snapshot");
            let lines = missing_listing(&now, |_| Ok("test-owner".into())).expect("listing");
            for path in now.record.files.keys() {
                assert!(lines.iter().any(|line| line.starts_with(path) && line.contains("old: missing") && line.contains("test-owner")));
            }
            assert!(lines.iter().any(|line| line.starts_with("Default kernel:")));
            assert!(lines.iter().any(|line| line.starts_with("GRUB saved entry:")));
            assert!(lines.iter().any(|line| line.starts_with("GRUB next entry:")));
        }
    }
}

// Called only after administrator authorization, while the state lock is held.
#[cfg(test)]
fn repair_migration_marker(root: &Path, scan: impl FnOnce() -> io::Result<Option<i32>>) -> io::Result<()> {
    let uid = nix::unistd::getuid().as_raw();
    let dir = boot_integrity::private_dir(root, Path::new("var/lib/avalonos"), uid)?;
    repair_migration_marker_at(&dir, uid, scan)
}
fn repair_migration_marker_at(dir: &std::fs::File, uid: u32, scan: impl FnOnce() -> io::Result<Option<i32>>) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;
    let stamp_file = boot_integrity::open_at(dir, "integrity-migrate", OFlag::O_RDONLY | OFlag::O_NONBLOCK, Mode::empty());
    let stamp_valid = match stamp_file {
        Ok(file) => Some(matches!(file.metadata(), Ok(m) if m.is_file() && m.uid() == uid && m.mode() & 0o7777 == 0o600)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(_) => Some(false),
    };
    if stamp_valid == Some(false) {
        boot_integrity::remove_at(dir, "integrity-migrate")?;
        dir.sync_all()?;
        return Err(bad("invalid integrity migration stamp cleared; retry recovery"));
    }
    if !boot_integrity::marker::check_at(dir, uid) {
        if !matches!(scan(), Ok(Some(0 | 1))) {
            eprintln!("dnf config scan failed; marker not written (run dnf-config-scan --diagnose)");
            return Err(bad("dnf config scan failed"));
        }
        let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| bad("invalid system time"))?.as_secs();
        boot_integrity::atomic_write_at(dir, "hardening.ok", boot_integrity::marker::render(time).as_bytes())?;
    }
    boot_integrity::remove_at(dir, "integrity-migrate")?;
    dir.sync_all()
}

fn bad(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }
fn input(prompt: &str, limit: usize) -> io::Result<String> {
    print!("{prompt}"); io::stdout().flush()?;
    let mut line = String::new();
    let count = io::stdin().lock().take((limit + 1) as u64).read_line(&mut line)?;
    if count == 0 || count > limit || !line.ends_with('\n') { return Err(bad("invalid or oversized input")); }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}
mod runner {
    include!("verify.rs");
    pub fn execute(program: &str, args: &[&str]) -> std::io::Result<(Option<i32>, Vec<u8>, Vec<u8>)> {
        let out = SystemRunner.run(program, args)?;
        Ok((out.code, out.stdout, out.stderr))
    }
}
fn command(program: &str, args: &[&str]) -> io::Result<(Option<i32>, Vec<u8>, Vec<u8>)> {
    runner::execute(program, args)
}
fn command_ok(program: &str, args: &[&str]) -> io::Result<()> {
    if command(program, args)?.0 == Some(0) { Ok(()) } else { Err(bad("command failed")) }
}
fn owner(path: &str) -> io::Result<String> {
    let (code, stdout, _) = command("/usr/bin/rpm", &["-qf", "--", path])?;
    if code != Some(0) { return Ok("unowned or missing".into()); }
    Ok(display_safe(&String::from_utf8_lossy(&stdout)))
}
fn wheel_member(name: &str, primary: u32, wheel_gid: u32, members: &[String]) -> bool {
    name == "root" || primary == wheel_gid || members.iter().any(|m| m == name)
}
fn authorized(name: &str) -> io::Result<bool> {
    if name.is_empty() || name.len() > 256 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) { return Ok(false); }
    let user = User::from_name(name).map_err(io::Error::other)?.ok_or_else(|| bad("unknown user"))?;
    if name == "root" { return Ok(user.uid.is_root()); }
    let wheel = Group::from_name("wheel").map_err(io::Error::other)?.ok_or_else(|| bad("wheel group missing"))?;
    Ok(wheel_member(name, user.gid.as_raw(), wheel.gid.as_raw(), &wheel.mem))
}
struct PamConversation { name: String, password: Zeroizing<String> }
impl pam::Converse for PamConversation {
    fn prompt_echo(&mut self, _: &std::ffi::CStr) -> Result<std::ffi::CString, ()> { std::ffi::CString::new(self.name.as_bytes()).map_err(|_| ()) }
    fn prompt_blind(&mut self, _: &std::ffi::CStr) -> Result<std::ffi::CString, ()> { std::ffi::CString::new(self.password.as_bytes()).map_err(|_| ()) }
    fn info(&mut self, msg: &std::ffi::CStr) { println!("{}", display_safe(&msg.to_string_lossy())); }
    fn error(&mut self, msg: &std::ffi::CStr) { eprintln!("{}", display_safe(&msg.to_string_lossy())); }
    fn username(&self) -> &str { &self.name }
}
fn authenticate() -> io::Result<()> {
    let name = input("Administrator user name: ", 256)?;
    if !authorized(&name)? { return Err(bad("user is not root or a wheel member")); }
    print!("Password: "); io::stdout().flush()?;
    crossterm::terminal::enable_raw_mode()?;
    let result = (|| -> io::Result<String> {
        use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
        let mut password = Zeroizing::new(String::new());
        loop {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Release { continue; }
                match key.code {
                    KeyCode::Enter => return Ok(std::mem::take(&mut *password)),
                    KeyCode::Backspace => { password.pop(); },
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => { password.zeroize(); return Err(bad("cancelled")); },
                    KeyCode::Char(c) if !c.is_control() && password.len() + c.len_utf8() <= 1024 => password.push(c),
                    _ => (),
                }
            }
        }
    })();
    let restore = crossterm::terminal::disable_raw_mode();
    println!();
    let mut password = result?;
    if let Err(e) = restore { password.zeroize(); return Err(e); }
    let result = (|| -> io::Result<()> {
        let conversation = PamConversation { name: name.clone(), password: Zeroizing::new(std::mem::take(&mut password)) };
        let mut auth = pam::Authenticator::with_handler("avalonos-rebaseline", conversation).map_err(|_| bad("PAM initialization failed"))?;
        auth.authenticate().map_err(|_| bad("authentication or account check failed"))
    })();
    password.zeroize();
    result
}
fn verify_packages() -> io::Result<(Option<i32>, Vec<u8>, Vec<u8>)> {
    command("/usr/bin/rpm", boot_integrity::rpm::PACKAGES)
}
const TRUNCATED: &str = "[diagnostic report truncated]";
fn diagnostic_report(code: Option<i32>, stdout: &[u8], stderr: &[u8], failure: io::Result<Vec<String>>) -> Vec<String> {
    let mut lines = Vec::new();
    let mut truncated = false;
    let mut add = |line: &str| {
        let safe = display_safe(line);
        let mut chars = safe.chars();
        let bounded: String = chars.by_ref().take(512).collect();
        if chars.next().is_some() { truncated = true; }
        if lines.len() < 40 { lines.push(bounded); } else { truncated = true; }
    };
    add(&format!("RPM verification exit status: {code:?}"));
    let stdout_text = String::from_utf8_lossy(stdout);
    let stderr_text = String::from_utf8_lossy(stderr);
    let reasons = failure.unwrap_or_else(|_| vec!["hardening failure report unavailable or invalid".to_owned()]);
    let mut output_lines = stdout_text.lines();
    let mut error_lines = stderr_text.lines();
    let mut reason_lines = reasons.iter();
    loop {
        let output = output_lines.next();
        let error = error_lines.next();
        let reason = reason_lines.next();
        if output.is_none() && error.is_none() && reason.is_none() { break; }
        if let Some(line) = output { add(line); }
        if let Some(line) = error { add(&format!("RPM stderr: {line}")); }
        if let Some(line) = reason { add(line); }
    }
    if truncated {
        if lines.len() == 40 { lines.pop(); }
        lines.push(TRUNCATED.to_owned());
    }
    lines
}
fn emit_report(lines: &[String]) {
    // Write to stderr (tty1) and best-effort forward the same bounded, sanitized lines
    // to the systemd journal; logging errors cannot panic or change the decision.
    {
        let mut stderr = io::stderr().lock();
        for line in lines { let _ = writeln!(stderr, "{line}"); }
    }
    if let Ok(mut child) = Command::new("/usr/bin/logger")
        .args(["-t", "avalonos-hardening-recovery"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            for line in lines {
                if writeln!(stdin, "{line}").is_err() {
                    break;
                }
            }
        }
        let _ = child.wait();
    }
}
#[derive(Debug, PartialEq, Eq)]
enum PreUserAction { Reboot, PowerOff, Exit }
fn pre_user_prompt(reader: &mut impl BufRead, writer: &mut impl Write) -> io::Result<PreUserAction> {
    writeln!(writer, "No local administrator account exists yet.")?;
    writeln!(writer, "Boot the AvalonOS install ISO and choose \"Rescue a Fedora system\".")?;
    writeln!(writer, "Capture rpm -V output for the AvalonOS packages.")?;
    writeln!(writer, "Restore or reinstall affected signed packages from the rescue environment against the mounted target; do not run the installed recovery binary.")?;
    writeln!(writer, "Reboot after recovery.")?;
    for _ in 0..3 {
        write!(writer, "[r] Reboot / [p] Power off: ")?;
        writer.flush()?;
        let mut line = String::new();
        let count = match reader.by_ref().take(65).read_line(&mut line) { Ok(n) => n, Err(_) => return Ok(PreUserAction::Exit) };
        if count == 0 || count > 64 || !line.ends_with('\n') { return Ok(PreUserAction::Exit); }
        match line.trim() {
            "r" => return Ok(PreUserAction::Reboot),
            "p" => return Ok(PreUserAction::PowerOff),
            _ => writeln!(writer, "Invalid choice.")?,
        }
    }
    Ok(PreUserAction::Exit)
}
fn pre_user_recovery() -> io::Result<()> {
    let action = pre_user_prompt(&mut io::stdin().lock(), &mut io::stdout().lock())?;
    match action {
        PreUserAction::Reboot => command_ok("/usr/bin/systemctl", &["reboot"]),
        PreUserAction::PowerOff => command_ok("/usr/bin/systemctl", &["poweroff"]),
        PreUserAction::Exit => Ok(()),
    }
}

fn reasons() -> io::Result<Vec<String>> {
    let dir = boot_integrity::private_dir(Path::new("/"), Path::new("run/avalonos"), 0)?;
    let f = boot_integrity::open_at(&dir, "hardening.failed", nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_NONBLOCK, nix::sys::stat::Mode::empty())?;
    if !f.metadata()?.is_file() { return Err(bad("invalid failure report")); }
    let mut data = Vec::new(); f.take(65537).read_to_end(&mut data)?;
    if data.len() > 65536 { return Err(bad("failure report too large")); }
    let text = std::str::from_utf8(&data).map_err(|_| bad("invalid failure report"))?;
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    if lines.is_empty() { return Err(bad("empty failure report")); }
    Ok(lines)
}
fn verify_and_start() -> io::Result<()> {
    command_ok("/usr/libexec/avalonos/hardening-verify", &[])?;
    command_ok("/usr/bin/systemctl", &["start", "systemd-user-sessions.service", "greetd.service"])
}
pub fn run() -> io::Result<()> {
    if !nix::unistd::Uid::effective().is_root() { return Err(bad("recovery must run as root")); }
    let args: Vec<_> = std::env::args_os().collect();
    let offline = args.len() == 2 && args[1] == "rebaseline";
    if args.len() != 1 && !offline { return Err(bad("usage: hardening-recovery [rebaseline]")); }
    let pre_user = match std::fs::symlink_metadata("/var/lib/avalonos/user-ready") {
        Ok(_) => false,
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Err(e) => return Err(e),
    };
    let result = verify_packages();
    let (code, stdout, stderr) = match result {
        Ok(output) => output,
        Err(_) => {
            emit_report(&diagnostic_report(None, b"", b"RPM verification could not run", reasons()));
            if !offline && pre_user { return pre_user_recovery(); }
            return Err(bad("RPM verification could not run"));
        }
    };
    let classification = boot_integrity::rpm::classify(code, &stdout, &stderr);
    if (!offline && pre_user) || classification.is_err() {
        emit_report(&diagnostic_report(code, &stdout, &stderr, reasons()));
    }
    if !offline && pre_user { return pre_user_recovery(); }
    classification.map_err(bad)?;
    if offline { return baseline::review_and_accept(Path::new("/"), true); }
    let reasons = reasons()?;
    for reason in &reasons { println!("{}", display_safe(reason)); }
    let boot = reasons.iter().any(|r| r.starts_with("boot baseline"));
    let known = reasons.iter().all(|r| r.starts_with("boot baseline") || matches!(r.as_str(), "dnf config scan failed" | "dnf.conf required settings missing or invalid" | "sshd present or cannot be inspected" | "root password field empty or unreadable" | "hardening marker missing or invalid"));
    if !known { return Err(bad("failure requires manual investigation")); }
    if boot { baseline::review_and_accept(Path::new("/"), false)?; }
    else if reasons.iter().any(|r| r == "hardening marker missing or invalid") {
        authenticate()?;
        baseline::repair_marker(Path::new("/"))?;
    }
    if reasons.iter().any(|r| !r.starts_with("boot baseline")) { command_ok("/usr/libexec/avalonos/cis-apply", &[])?; }
    verify_and_start()
}

#[cfg(test)]
mod authorization_tests {
    use super::*;
    #[test] fn wheel_and_primary_group() {
        let members = vec!["alice".to_owned()];
        assert!(wheel_member("root", 0, 10, &members));
        assert!(wheel_member("alice", 100, 10, &members));
        assert!(wheel_member("bob", 10, 10, &members));
        assert!(!wheel_member("mallory", 100, 10, &members));
        assert!(!wheel_member("ali", 100, 10, &members));
    }
}

#[cfg(test)]
mod migration_marker_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn symlink_stamp_is_refused() {
        let d = tempfile::tempdir().expect("tempdir");
        let dir = d.path().join("var/lib/avalonos");
        fs::create_dir_all(&dir).expect("state");
        fs::write(dir.join("target"), b"").expect("target");
        symlink("target", dir.join("integrity-migrate")).expect("symlink");
        assert!(repair_migration_marker(d.path(), || panic!("must not scan")).is_err());
        assert!(!dir.join("integrity-migrate").exists());
        assert!(!dir.join("hardening.ok").exists());
    }

    #[test]
    fn accepted_scan_writes_marker_and_removes_stamp() {
        for code in [0, 1] {
            let d = tempfile::tempdir().expect("tempdir");
            let dir = d.path().join("var/lib/avalonos");
            fs::create_dir_all(&dir).expect("state");
            fs::write(dir.join("integrity-migrate"), b"").expect("stamp");
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.join("integrity-migrate"), fs::Permissions::from_mode(0o600)).expect("mode");
            fs::write(dir.join("hardening.ok"), b"invalid").expect("invalid marker");
            repair_migration_marker(d.path(), || Ok(Some(code))).expect("repair");
            assert!(boot_integrity::marker::valid(&fs::read(dir.join("hardening.ok")).expect("marker")));
            assert!(!dir.join("integrity-migrate").exists());
        }
    }

    #[test]
    fn repairs_content_valid_marker_with_insecure_mode() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().expect("tempdir");
        let dir = d.path().join("var/lib/avalonos");
        fs::create_dir_all(&dir).expect("state");
        fs::write(dir.join("hardening.ok"), boot_integrity::marker::render(1)).expect("marker");
        fs::set_permissions(dir.join("hardening.ok"), fs::Permissions::from_mode(0o644)).expect("mode");
        repair_migration_marker(d.path(), || Ok(Some(0))).expect("repair");
        assert!(boot_integrity::marker::check(d.path(), nix::unistd::getuid().as_raw()));
    }

    #[test]
    fn wrong_owner_is_repaired_using_expected_uid() {
        let d = tempfile::tempdir().expect("tempdir");
        let dir = d.path().join("var/lib/avalonos");
        fs::create_dir_all(&dir).expect("state");
        boot_integrity::atomic_write_at(&std::fs::File::open(&dir).expect("dir"), "hardening.ok", boot_integrity::marker::render(1).as_bytes()).expect("marker");
        let other = nix::unistd::getuid().as_raw().checked_add(1).expect("uid");
        assert!(!boot_integrity::marker::check(d.path(), other));
        repair_migration_marker_at(&std::fs::File::open(&dir).expect("dir"), other, || Ok(Some(0))).expect("repair");
        assert_ne!(fs::read(dir.join("hardening.ok")).expect("marker"), boot_integrity::marker::render(1).as_bytes());
    }

    #[test]
    fn valid_marker_clears_stamp_without_scan() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().expect("tempdir");
        let dir = d.path().join("var/lib/avalonos");
        fs::create_dir_all(&dir).expect("state");
        boot_integrity::atomic_write_at(&std::fs::File::open(&dir).expect("dir"), "hardening.ok", boot_integrity::marker::render(1).as_bytes()).expect("marker");
        fs::write(dir.join("integrity-migrate"), b"").expect("stamp");
        fs::set_permissions(dir.join("integrity-migrate"), fs::Permissions::from_mode(0o600)).expect("mode");
        repair_migration_marker(d.path(), || panic!("must not scan")).expect("clear");
        assert!(!dir.join("integrity-migrate").exists());
    }

    #[test]
    fn failed_scan_does_not_write_marker() {
        let d = tempfile::tempdir().expect("tempdir");
        let dir = d.path().join("var/lib/avalonos");
        fs::create_dir_all(&dir).expect("state");
        fs::write(dir.join("integrity-migrate"), b"").expect("stamp");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.join("integrity-migrate"), fs::Permissions::from_mode(0o600)).expect("mode");
        assert!(repair_migration_marker(d.path(), || Ok(Some(2))).is_err());
        assert!(!dir.join("hardening.ok").exists());
        assert!(!dir.join("boot-baseline.v1").exists());
        assert!(dir.join("integrity-migrate").exists());
    }
}
