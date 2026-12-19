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

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::time::{Duration, Instant};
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

    fn changed_listing(old: &Snapshot, now: &Snapshot, mut owner: impl FnMut(&str) -> io::Result<String>) -> io::Result<(Vec<String>, Vec<String>)> {
        let paths = old.record.changed_paths(&now.record);
        let mut display = Vec::new();
        for path in &paths {
            display.push(super::format_diff(path, old.record.files.get(path), now.record.files.get(path), &owner(path)?));
        }
        if old.record.default != now.record.default {
            display.push(format!("Default kernel: {} -> {}", old.record.default, now.record.default));
        }
        if old.saved != now.saved {
            display.push(format!("GRUB saved entry: {} -> {}", old.saved, now.saved));
        }
        if old.next != now.next {
            display.push(format!("GRUB next entry: {} -> {}", old.next, now.next));
        }
        Ok((display, paths))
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
        let (mut display, paths) = if let Some(old) = &old {
            changed_listing(old, &now, super::owner)?
        } else {
            (missing_listing(&now, super::owner)?, now.record.files.keys().cloned().collect())
        };
        match open_state(&dir, "boot-baseline.log", 4 * 1024 * 1024) {
            Ok(data) => if let Some(line) = String::from_utf8_lossy(&data).lines().last() {
                display.push(format!("Last baseline event: {line}"));
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        super::review_display(&display, |line| println!("{line}"), |prompt| super::input(prompt, 64), || {
            if offline {
                if super::input("Type REBASELINE to accept: ", 64)? != "REBASELINE" { return Err(bad("acceptance cancelled")); }
            } else if super::input("Accept the current boot files as the new baseline? [y/N] ", 16)? != "y" {
                return Err(bad("acceptance cancelled"));
            }
            Ok(())
        })?;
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
        fn next_entry_only_is_reviewed_safely() {
            let d = tempfile::tempdir().expect("tempdir");
            fs::create_dir_all(d.path().join("boot")).expect("boot");
            fs::write(d.path().join("boot/vmlinuz-1"), b"kernel").expect("kernel");
            let mut old = snapshot(d.path()).expect("snapshot");
            let mut now = snapshot(d.path()).expect("snapshot");
            old.next = "old\u{202e}entry".into();
            now.next = "new\x1bentry".into();
            let (lines, paths) = changed_listing(&old, &now, |_| panic!("no file changes")).expect("listing");
            assert!(paths.is_empty());
            let mut shown = Vec::new();
            super::super::review_display(&lines, |line| shown.push(line.to_owned()), |_| panic!("one page"), || Ok(())).expect("review");
            assert_eq!(shown, ["Page 1/1", "GRUB next entry: oldentry -> newentry"]);
        }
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

#[derive(Debug)]
struct Permanent(&'static str);
impl std::fmt::Display for Permanent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.0) }
}
impl std::error::Error for Permanent {}
fn permanent(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, Permanent(message)) }
pub fn exit_code(error: &io::Error) -> i32 {
    if error.get_ref().is_some_and(|e| e.is::<Permanent>()) { 78 } else { 1 }
}
fn review_display(display: &[String], mut emit: impl FnMut(&str), mut next_page: impl FnMut(&str) -> io::Result<String>, confirm: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let lines: Vec<String> = display.iter().flat_map(|line| line.split('\n')).map(display_safe).collect();
    if lines.iter().any(|line| line.chars().count() > 512) {
        return Err(permanent("boot baseline diff line too long; inspect using offline rescue media"));
    }
    let mut page_ranges = Vec::new();
    let mut start = 0;
    let mut rows = 0;
    for (index, line) in lines.iter().enumerate() {
        let height = line.chars().count().max(1).div_ceil(80);
        if rows + height > 18 {
            page_ranges.push(start..index);
            start = index;
            rows = 0;
        }
        rows += height;
    }
    if start < lines.len() { page_ranges.push(start..lines.len()); }
    let pages = page_ranges.len();
    for (index, range) in page_ranges.into_iter().enumerate() {
        emit(&format!("Page {}/{}", index + 1, pages));
        let page = &lines[range];
        for line in page { emit(line); }
        if index + 1 < pages {
            let prompt = format!("Page {}/{} — press Enter to view next page (or 'q' to abort): ", index + 1, pages);
            if !next_page(&prompt)?.is_empty() { return Err(bad("review cancelled")); }
        }
    }
    confirm()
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
    #[cfg(test)]
    pub fn autoupdate_policy(path: &std::path::Path) -> Result<&'static str, &'static str> {
        check_autoupdate_link(path)
    }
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
    fn info(&mut self, msg: &std::ffi::CStr) { for line in bounded_display([msg.to_string_lossy().as_ref()]) { println!("{line}"); } }
    fn error(&mut self, msg: &std::ffi::CStr) { for line in bounded_display([msg.to_string_lossy().as_ref()]) { eprintln!("{line}"); } }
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
pub fn bounded_display<'a>(input: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut lines = Vec::new();
    let mut truncated = false;
    for value in input {
        for line in value.split('\n') {
            let safe = display_safe(line);
            let mut chars = safe.chars();
            let bounded: String = chars.by_ref().take(512).collect();
            if chars.next().is_some() { truncated = true; }
            if lines.len() < 40 { lines.push(bounded); } else { truncated = true; break; }
        }
        if lines.len() == 40 && truncated { break; }
    }
    if truncated { if lines.len() == 40 { lines.pop(); } lines.push(TRUNCATED.to_owned()); }
    lines
}
fn diagnostic_report(code: Option<i32>, stdout: &[u8], stderr: &[u8], failure: io::Result<Vec<String>>) -> Vec<String> {
    let mut lines = vec![format!("RPM verification exit status: {code:?}")];
    let stdout_text = String::from_utf8_lossy(stdout);
    let stderr_text = String::from_utf8_lossy(stderr);
    let reasons = failure.unwrap_or_else(|_| vec!["hardening failure report unavailable or invalid".to_owned()]);
    let mut output = stdout_text.lines(); let mut error = stderr_text.lines(); let mut reason = reasons.iter();
    loop {
        let a = output.next(); let b = error.next(); let c = reason.next();
        if a.is_none() && b.is_none() && c.is_none() { break; }
        if let Some(line) = a { lines.push(line.to_owned()); }
        if let Some(line) = b { lines.push(format!("RPM stderr: {line}")); }
        if let Some(line) = c { lines.push(line.clone()); }
    }
    bounded_display(lines.iter().map(String::as_str))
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
        .process_group(0)
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let data = lines.join("\n") + "\n";
            std::thread::spawn(move || { let _ = stdin.write_all(data.as_bytes()); });
        }
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if start.elapsed() < Duration::from_secs(5) => std::thread::sleep(Duration::from_millis(10)),
                _ => { boot_integrity::kill_process_group(&mut child); break; }
            }
        }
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
    dispatch_pre_user(action, command_ok)
}
fn dispatch_pre_user(action: PreUserAction, mut run: impl FnMut(&str, &[&str]) -> io::Result<()>) -> io::Result<()> {
    match action {
        PreUserAction::Reboot => run("/usr/bin/systemctl", &["reboot"]),
        PreUserAction::PowerOff => run("/usr/bin/systemctl", &["poweroff"]),
        PreUserAction::Exit => Err(io::Error::other("pre-user prompt timed out or invalid input; retrying")),
    }
}

fn reasons() -> io::Result<Vec<String>> {
    reasons_at(Path::new("/"), 0)
}
fn reasons_at(root: &Path, uid: u32) -> io::Result<Vec<String>> {
    (|| -> io::Result<Vec<String>> {
        let dir = boot_integrity::private_dir(root, Path::new("run/avalonos"), uid)?;
        let f = boot_integrity::open_at(&dir, "hardening.failed", nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_NONBLOCK, nix::sys::stat::Mode::empty())?;
        if !f.metadata()?.is_file() { return Err(bad("invalid failure report")); }
        let mut data = Vec::new(); f.take(65537).read_to_end(&mut data)?;
        if data.len() > 65536 { return Err(bad("failure report too large")); }
        let text = std::str::from_utf8(&data).map_err(|_| bad("invalid failure report"))?;
        let lines: Vec<String> = text.lines().map(str::to_owned).collect();
        if !text.ends_with('\n') || lines.is_empty() || lines.iter().any(|line| line.trim().is_empty() || line.chars().any(char::is_control)) { return Err(bad("invalid failure report")); }
        Ok(lines)
    })().map_err(|_| permanent("hardening failure report unavailable or invalid"))
}
fn verify_and_start() -> io::Result<()> {
    command_ok("/usr/libexec/avalonos/hardening-verify", &[])?;
    command_ok("/usr/bin/systemctl", &["start", "systemd-user-sessions.service", "greetd.service"])
}
fn local_read(root: &Path, name: &str) -> io::Result<Vec<u8>> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(root.join(name))?;
    if !f.metadata()?.is_file() { return Err(bad("not a regular file")); }
    let mut data = Vec::new(); f.take(1_048_577).read_to_end(&mut data)?;
    if data.len() > 1_048_576 { return Err(bad("file too large")); }
    Ok(data)
}
fn usable_admin(shadow: &[u8], group: &[u8], passwd: &[u8]) -> bool {
    let (Ok(shadow), Ok(group), Ok(passwd)) = (std::str::from_utf8(shadow), std::str::from_utf8(group), std::str::from_utf8(passwd)) else { return false; };
    let mut wheel = group.lines().filter_map(|line| line.strip_prefix("wheel:"));
    let (gid, members) = match (wheel.next(), wheel.next()) {
        (Some(line), None) => {
            let fields: Vec<_> = line.split(':').collect();
            if fields.len() != 3 { return false; }
            let Ok(gid) = fields[1].parse::<u32>() else { return false; };
            (Some(gid), fields[2].split(',').collect::<Vec<_>>())
        },
        (None, None) => (None, Vec::new()),
        _ => return false,
    };
    let mut primary = std::collections::HashSet::new();
    let mut users = std::collections::HashSet::new();
    for line in passwd.lines() {
        let fields: Vec<_> = line.split(':').collect();
        if fields.len() != 7 || fields[0].is_empty() || !users.insert(fields[0]) { return false; }
        let Ok(user_uid) = fields[2].parse::<u32>() else { return false; };
        let Ok(user_gid) = fields[3].parse::<u32>() else { return false; };
        if fields[0] == "root" && user_uid != 0 { return false; }
        if gid == Some(user_gid) { primary.insert(fields[0]); }
    }
    let mut seen = std::collections::HashSet::new();
    let mut usable = false;
    for line in shadow.lines() {
        let Some((name, rest)) = line.split_once(':') else { return false; };
        let Some((password, _)) = rest.split_once(':') else { return false; };
        if !seen.insert(name) { return false; }
        if users.contains(name) && (name == "root" || members.contains(&name) || primary.contains(name)) && !password.is_empty() && !password.starts_with('!') && !password.starts_with('*') { usable = true; }
    }
    usable
}
#[derive(Debug, PartialEq, Eq)]
enum UserState { PreUser, PostUser }
fn user_ready(root: &Path) -> io::Result<UserState> {
    user_ready_with_uid(root, 0)
}
fn user_ready_with_uid(root: &Path, uid: u32) -> io::Result<UserState> {
    let path = root.join("var/lib/avalonos/user-ready");
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(UserState::PreUser),
        Err(_) => return Err(permanent("user-ready marker unreadable")),
    };
    let valid = |m: &fs::Metadata| m.file_type().is_file() && !m.file_type().is_symlink() && m.uid() == uid;
    if !valid(&meta) { return Err(permanent("invalid user-ready marker")); }
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(&path)
        .map_err(|_| permanent("user-ready marker unreadable"))?;
    if !file.metadata().is_ok_and(|opened| valid(&opened) && opened.dev() == meta.dev() && opened.ino() == meta.ino()) { return Err(permanent("invalid user-ready marker")); }
    let shadow = local_read(root, "etc/shadow").map_err(|_| permanent("local account files unreadable"))?;
    let group = local_read(root, "etc/group").map_err(|_| permanent("local account files unreadable"))?;
    let passwd = local_read(root, "etc/passwd").map_err(|_| permanent("local account files unreadable"))?;
    if !usable_admin(&shadow, &group, &passwd) { return Err(permanent("no usable local administrator")); }
    Ok(UserState::PostUser)
}
trait RecoveryActions {
    fn authenticate(&mut self) -> io::Result<()>;
    fn review(&mut self) -> io::Result<()>;
    fn repair(&mut self) -> io::Result<()>;
    fn apply(&mut self) -> io::Result<()>;
    fn start(&mut self) -> io::Result<()>;
}
struct SystemActions;
impl RecoveryActions for SystemActions {
    fn authenticate(&mut self) -> io::Result<()> { authenticate() }
    fn review(&mut self) -> io::Result<()> { baseline::review_and_accept(Path::new("/"), false) }
    fn repair(&mut self) -> io::Result<()> { baseline::repair_marker(Path::new("/")) }
    fn apply(&mut self) -> io::Result<()> { command_ok("/usr/libexec/avalonos/cis-apply", &[]) }
    fn start(&mut self) -> io::Result<()> { verify_and_start() }
}
fn post_user(reasons: &[String], actions: &mut impl RecoveryActions) -> io::Result<()> {
    let boot = reasons.iter().any(|r| r.starts_with("boot baseline"));
    let known = reasons.iter().all(|r| r.starts_with("boot baseline") || matches!(r.as_str(),
        "dnf config scan failed" | "dnf.conf required settings missing or invalid" | "sshd present or cannot be inspected" |
        "root password field empty or unreadable" | "hardening marker missing or invalid" |
        "akmods tmp group is not root or akmods"));
    if !known { return Err(permanent("failure requires manual investigation")); }
    actions.authenticate()?;
    if boot { actions.review()?; }
    else if reasons.iter().any(|r| r == "hardening marker missing or invalid") { actions.repair()?; }
    if reasons.iter().any(|r| !r.starts_with("boot baseline")) { actions.apply()?; }
    actions.start()
}
fn pre_user_for_mode(offline: bool, ready: impl FnOnce() -> io::Result<UserState>) -> io::Result<bool> {
    if offline { Ok(false) } else { Ok(ready()? == UserState::PreUser) }
}
fn pre_user_reasons(offline: bool, pre_user: bool, load: impl FnOnce() -> io::Result<Vec<String>>) -> io::Result<Option<Vec<String>>> {
    if !offline && pre_user { Ok(Some(load()?)) } else { Ok(None) }
}
pub fn run() -> io::Result<()> {
    if !nix::unistd::Uid::effective().is_root() { return Err(bad("recovery must run as root")); }
    let args: Vec<_> = std::env::args_os().collect();
    let offline = args.len() == 2 && args[1] == "rebaseline";
    if args.len() != 1 && !offline { return Err(bad("usage: hardening-recovery [rebaseline]")); }
    let pre_user = pre_user_for_mode(offline, || user_ready(Path::new("/")))?;
    let pre_user_reasons = pre_user_reasons(offline, pre_user, reasons)?;
    let result = verify_packages();
    let (code, stdout, stderr) = match result {
        Ok(output) => output,
        Err(_) => {
            emit_report(&diagnostic_report(None, b"", b"RPM verification could not run", pre_user_reasons.clone().map_or_else(reasons, Ok)));
            if !offline && pre_user { return pre_user_recovery(); }
            return Err(permanent("RPM verification could not run"));
        }
    };
    let classification = boot_integrity::rpm::classify(code, &stdout, &stderr);
    if let Err(reason) = classification {
        emit_report(&diagnostic_report(code, &stdout, &stderr, pre_user_reasons.clone().map_or_else(reasons, Ok)));
        if !offline && pre_user { return pre_user_recovery(); }
        return Err(permanent(reason));
    }
    if let Err(reason) = boot_integrity::rpm::check_autoupdate_link(Path::new("/etc/dnf/automatic.conf.d/50-avalonos-autoupdate.conf")) {
        emit_report(&diagnostic_report(code, &stdout, &stderr, Ok(vec![reason.to_owned()])));
        if !offline && pre_user { return pre_user_recovery(); }
        return Err(permanent(reason));
    }
    if !offline && pre_user {
        emit_report(&diagnostic_report(code, &stdout, &stderr, pre_user_reasons.clone().map_or_else(reasons, Ok)));
        return pre_user_recovery();
    }
    if offline { return baseline::review_and_accept(Path::new("/"), true); }
    let reasons = reasons()?;
    for line in bounded_display(reasons.iter().map(String::as_str)) { println!("{line}"); }
    post_user(&reasons, &mut SystemActions)
}

#[cfg(test)]
mod authorization_tests {
    use super::*;
    #[derive(Default)]
    struct FakeActions { calls: Vec<&'static str>, fail_auth: bool }
    impl RecoveryActions for FakeActions {
        fn authenticate(&mut self) -> io::Result<()> { self.calls.push("auth"); if self.fail_auth { Err(bad("denied")) } else { Ok(()) } }
        fn review(&mut self) -> io::Result<()> { self.calls.push("review"); Ok(()) }
        fn repair(&mut self) -> io::Result<()> { self.calls.push("repair"); Ok(()) }
        fn apply(&mut self) -> io::Result<()> { self.calls.push("apply"); Ok(()) }
        fn start(&mut self) -> io::Result<()> { self.calls.push("start"); Ok(()) }
    }
    #[test] fn authentication_precedes_all_recovery_actions() {
        for reason in ["dnf config scan failed", "dnf.conf required settings missing or invalid", "sshd present or cannot be inspected", "root password field empty or unreadable", "hardening marker missing or invalid", "akmods tmp group is not root or akmods"] {
            for boot in [false, true] {
                let mut reasons = vec![reason.to_owned()];
                if boot { reasons.push("boot baseline missing".to_owned()); }
                let mut ok = FakeActions::default();
                post_user(&reasons, &mut ok).expect("dispatch");
                let mut expected = vec!["auth"];
                if boot { expected.push("review"); } else if reason == "hardening marker missing or invalid" { expected.push("repair"); }
                expected.extend(["apply", "start"]);
                assert_eq!(ok.calls, expected);
                let mut denied = FakeActions { fail_auth: true, ..Default::default() };
                assert!(post_user(&reasons, &mut denied).is_err());
                assert_eq!(denied.calls, ["auth"]);
            }
        }
    }
    #[test] fn strict_user_ready_and_local_admin() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().expect("temp");
        let root = d.path();
        fs::create_dir_all(root.join("var/lib/avalonos")).expect("state");
        fs::create_dir_all(root.join("etc")).expect("etc");
        let marker = root.join("var/lib/avalonos/user-ready");
        let uid = nix::unistd::getuid().as_raw();
        assert_eq!(user_ready_with_uid(root, uid).expect("absent"), UserState::PreUser);
        symlink("missing", &marker).expect("link");
        assert_eq!(exit_code(&user_ready_with_uid(root, uid).unwrap_err()), 78);
        fs::remove_file(&marker).expect("remove"); fs::write(&marker, b"").expect("marker");
        assert_eq!(exit_code(&user_ready_with_uid(root, uid.checked_add(1).expect("uid")).unwrap_err()), 78);
        fs::write(root.join("etc/shadow"), b"root:!:1\nalice:$hash:1\n").expect("shadow");
        fs::write(root.join("etc/group"), b"wheel:x:10:\n").expect("group");
        fs::write(root.join("etc/passwd"), b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:10:Alice:/home/alice:/bin/sh\n").expect("passwd");
        assert_eq!(user_ready_with_uid(root, uid).expect("primary wheel"), UserState::PostUser);
        fs::write(root.join("etc/shadow"), b"root:!:1\nalice:*:1\n").expect("shadow");
        assert_eq!(exit_code(&user_ready_with_uid(root, uid).unwrap_err()), 78);
        fs::remove_file(root.join("etc/group")).expect("remove group");
        assert_eq!(exit_code(&user_ready_with_uid(root, uid).unwrap_err()), 78);
    }
    #[test] fn verify_and_recovery_share_autoupdate_policy() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().expect("temp");
        let path = d.path().join("autoupdate");
        assert_eq!(runner::autoupdate_policy(&path), boot_integrity::rpm::check_autoupdate_link(&path));
        symlink("/tmp/tampered", &path).expect("symlink");
        assert!(runner::autoupdate_policy(&path).is_err());
        assert_eq!(runner::autoupdate_policy(&path), boot_integrity::rpm::check_autoupdate_link(&path));
        fs::remove_file(&path).expect("remove");
        fs::write(&path, b"config").expect("file");
        assert_eq!(runner::autoupdate_policy(&path), boot_integrity::rpm::check_autoupdate_link(&path));
    }
    #[test] fn unknown_and_autoupdate_failures_are_permanent() {
        for reason in ["autoupdate link target is not allowed", "unknown"] {
            let mut actions = FakeActions::default();
            assert_eq!(exit_code(&post_user(&[reason.to_owned()], &mut actions).unwrap_err()), 78);
            assert!(actions.calls.is_empty());
        }
        assert_eq!(exit_code(&bad("authentication cancelled")), 1);
    }
    #[test] fn review_paginates_before_acceptance() {
        use std::cell::RefCell;
        for offline in [false, true] {
            let lines: Vec<_> = (0..45).map(|n| format!("/boot/file-{n}")).collect();
            let events = RefCell::new(Vec::new());
            review_display(&lines, |line| events.borrow_mut().push(line.to_owned()), |prompt| {
                events.borrow_mut().push(prompt.to_owned()); Ok(String::new())
            }, || { events.borrow_mut().push(if offline { "REBASELINE" } else { "y" }.into()); Ok(()) }).expect("review");
            let events = events.into_inner();
            for line in &lines { assert!(events.contains(line)); }
            assert!(events.iter().position(|x| x == "/boot/file-44").unwrap() < events.len() - 1);
            assert!(events.iter().any(|x| x == "Page 3/3"));
        }
    }
    #[test] fn review_paginates_by_visual_rows() {
        use std::cell::RefCell;
        let lines: Vec<_> = (0..5).map(|n| format!("{n}{}", "x".repeat(399))).collect();
        let events = RefCell::new(Vec::new());
        review_display(&lines, |line| events.borrow_mut().push(line.to_owned()), |prompt| {
            events.borrow_mut().push(prompt.to_owned()); Ok(String::new())
        }, || { events.borrow_mut().push("accept".into()); Ok(()) }).expect("review");
        let events = events.into_inner();
        let mut rows = 0;
        let mut pages = 0;
        let mut prompts = 0;
        for event in &events {
            if event.starts_with("Page ") && !event.contains("press Enter") {
                assert!(rows <= 18);
                rows = 0;
                pages += 1;
            } else if event.contains("press Enter") {
                prompts += 1;
            } else if event != "accept" {
                rows += event.chars().count().max(1).div_ceil(80);
            }
        }
        assert!(rows <= 18);
        assert_eq!(pages, 2);
        assert_eq!(prompts, pages - 1);
        assert_eq!(events.last().map(String::as_str), Some("accept"));
        for line in lines { assert!(events.contains(&line)); }
    }
    #[test] fn review_abort_and_long_lines_never_confirm_or_write() {
        for response in [Some("q"), None] {
            let d = tempfile::tempdir().expect("temp");
            let baseline = d.path().join("boot-baseline.v1");
            let lines: Vec<_> = (0..45).map(|n| format!("/boot/file-{n}")).collect();
            let mut shown = Vec::new();
            let result = review_display(&lines, |line| shown.push(line.to_owned()), |_| match response {
                Some(value) => Ok(value.into()), None => Err(bad("EOF")),
            }, || { fs::write(&baseline, b"accepted")?; Ok(()) });
            assert!(result.is_err());
            assert!(!shown.iter().any(|line| line.starts_with("Page 2/")));
            assert!(!baseline.exists());
        }
        let d = tempfile::tempdir().expect("temp");
        let baseline = d.path().join("boot-baseline.v1");
        let result = review_display(&["x".repeat(513)], |_| panic!("must not display partial line"), |_| panic!("must not page"), || fs::write(&baseline, b"accepted"));
        assert_eq!(exit_code(&result.unwrap_err()), 78);
        assert!(!baseline.exists());
    }
    #[test] fn offline_skips_account_readiness() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().expect("temp");
        let root = d.path();
        fs::create_dir_all(root.join("var/lib/avalonos")).expect("state");
        let marker = root.join("var/lib/avalonos/user-ready");
        let uid = nix::unistd::getuid().as_raw();
        assert!(!pre_user_for_mode(true, || user_ready_with_uid(root, uid)).expect("offline without marker"));
        for tampered in [false, true] {
            if tampered { symlink("missing", &marker).expect("symlink"); } else { fs::write(&marker, b"").expect("marker"); }
            assert!(!pre_user_for_mode(true, || user_ready_with_uid(root, uid)).expect("offline"));
            assert_eq!(exit_code(&pre_user_for_mode(false, || user_ready_with_uid(root, uid)).unwrap_err()), 78);
            fs::remove_file(&marker).expect("remove");
        }
    }
    #[test] fn invalid_failure_reports_are_permanent() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().expect("temp");
        fs::create_dir_all(d.path().join("run/avalonos")).expect("runtime");
        let path = d.path().join("run/avalonos/hardening.failed");
        let uid = nix::unistd::getuid().as_raw();
        assert_eq!(exit_code(&pre_user_reasons(false, true, || reasons_at(d.path(), uid)).unwrap_err()), 78);
        for contents in [Vec::new(), vec![0xff], b"\n".to_vec(), vec![b'x'; 65537]] {
            fs::write(&path, contents).expect("report");
            assert_eq!(exit_code(&reasons_at(d.path(), uid).unwrap_err()), 78);
            assert_eq!(exit_code(&pre_user_reasons(false, true, || reasons_at(d.path(), uid)).unwrap_err()), 78);
        }
        fs::remove_file(&path).expect("remove");
        symlink("missing", &path).expect("link");
        assert_eq!(exit_code(&reasons_at(d.path(), uid).unwrap_err()), 78);
        fs::remove_file(&path).expect("remove link");
        fs::create_dir(&path).expect("directory");
        assert_eq!(exit_code(&reasons_at(d.path(), uid).unwrap_err()), 78);
    }
    #[test] fn pre_user_dispatch_retries_and_only_runs_power_actions() {
        use std::io::Cursor;
        for (input, expected) in [("r\n", Some("reboot")), ("p\n", Some("poweroff")), ("", None), ("x\nx\nx\n", None)] {
            let mut screen = Vec::new();
            let action = pre_user_prompt(&mut Cursor::new(input), &mut screen).expect("prompt");
            let mut calls = Vec::new();
            let result = dispatch_pre_user(action, |program, args| { calls.push((program.to_owned(), args[0].to_owned())); Ok(()) });
            if let Some(expected) = expected { assert!(result.is_ok()); assert_eq!(calls, [("/usr/bin/systemctl".into(), expected.into())]); }
            else { assert_eq!(exit_code(&result.unwrap_err()), 1); assert!(calls.is_empty()); }
            let screen = String::from_utf8(screen).expect("utf8");
            assert!(!screen.contains("sulogin") && !screen.contains("[s]"));
        }
    }
    #[test] fn recovery_displays_are_bounded() {
        let inputs = vec![format!("{}\u{202e}\x1b", "x".repeat(600)); 50];
        let changes: Vec<_> = inputs.iter().map(|value| format_diff(value, None, None, "owner")).collect();
        for display in [bounded_display(inputs.iter().map(String::as_str)), bounded_display(changes.iter().map(String::as_str))] {
            assert_eq!(display.len(), 40);
            assert_eq!(display.last().map(String::as_str), Some(TRUNCATED));
            assert!(display.iter().all(|line| line.chars().count() <= 512 && !line.contains('\u{202e}') && !line.contains('\x1b')));
        }
    }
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
