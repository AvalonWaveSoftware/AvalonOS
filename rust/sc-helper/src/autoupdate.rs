//! Privileged management of the automatic update selection and timer.
#[path = "core.rs"]
pub mod core;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Output;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use nix::errno::Errno;
use nix::fcntl::{readlinkat, renameat};
use nix::unistd::{symlinkat, unlinkat, UnlinkatFlags};
use serde::Deserialize;
use core::{CoreError, Runner};

const DIR: &str = "etc/dnf/automatic.conf.d";
const LINK: &str = "50-avalonos-autoupdate.conf";
const SECURITY: &str = "/usr/share/avalonos/autoupdate/security.conf";
const ALL: &str = "/usr/share/avalonos/autoupdate/all.conf";
const TIMER: &str = "avalonos-autoupdate.timer";
const STOCK: &str = "dnf5-automatic.timer";
const STOCK_COMPAT: &str = "dnf-automatic.timer";
const STOCK_TIMERS: [&str; 2] = [STOCK, STOCK_COMPAT];
const TIMEOUT: Duration = Duration::from_secs(60);
const DOCS_CONFIG: &str = "/etc/dnf/libdnf5.conf.d/60-avalonos-docs.conf";
const DOCS_TEMPLATE: &[u8] = b"# Written by the AvalonOS Software Center. Delete to return to the packaged default.\n[main]\ntsflags=\n";

#[cfg(test)]
thread_local! {
    static FAIL_DOCS_HISTORY: std::cell::Cell<bool> = std::cell::Cell::new(false);
    static FAIL_DOCS_PARENT_SYNC: std::cell::Cell<bool> = std::cell::Cell::new(false);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode { Off, Security, All }
impl Mode {
    fn name(self) -> &'static str { match self { Self::Off => "off", Self::Security => "security", Self::All => "all" } }
    fn target(self) -> Option<&'static str> { match self { Self::Off => None, Self::Security => Some(SECURITY), Self::All => Some(ALL) } }
}
#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct Set { mode: String, #[serde(default)] docs_always: Option<bool> }
#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct Reset { #[serde(default)] docs_always: Option<bool> }

struct RunnerRef<'a>(&'a dyn Runner);
impl Runner for RunnerRef<'_> {
    fn run(&self, p: &'static str, a: &[String], i: Option<&[u8]>, t: Duration) -> Result<Output, CoreError> {
        self.0.run(p, a, i, t)
    }
}

fn docs_config_read(root: &Path) -> Result<Option<(Vec<u8>, u32)>, CoreError> {
    let path = root.join(DOCS_CONFIG.trim_start_matches('/'));
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    let owner = if root == Path::new("/") { 0 } else { nix::unistd::geteuid().as_raw() };
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != owner {
        return Err(CoreError::Invalid("unsafe docs config"));
    }
    let mut bytes = Vec::new();
    file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(CoreError::Invalid("docs config too large"));
    }
    Ok(Some((bytes, meta.mode() & 0o777)))
}

fn docs_state(root: &Path) -> serde_json::Value {
    match docs_config_read(root) {
        Ok(None) => serde_json::json!({"enabled": false}),
        Ok(Some((data, _))) if data == DOCS_TEMPLATE => serde_json::json!({"enabled": true}),
        _ => serde_json::json!({"error": "invalid-config"}),
    }
}

fn set_docs_default(root: &Path, runner: &dyn Runner, always: bool, uid: u32, record: bool) -> Result<(), CoreError> {
    let path = Path::new(DOCS_CONFIG);
    if always {
        core::write_then_scan(root, &RunnerRef(runner), path, DOCS_TEMPLATE)?;
    } else {
        let old = docs_config_read(root)?;
        if let Some((ref bytes, mode)) = old {
            let target = root.join(DOCS_CONFIG.trim_start_matches('/'));
            fs::remove_file(&target)?;
            let scan = File::open(target.parent().ok_or(CoreError::Invalid("missing parent"))?)
                .and_then(|dir| dir.sync_all())
                .map_err(CoreError::from)
                .and_then(|_| core::scan_gate(&RunnerRef(runner)).map(|_| ()));
            if let Err(error) = scan {
                core::write_config_atomic(root, path, bytes, mode)?;
                return Err(error);
            }
        } else {
            core::scan_gate(&RunnerRef(runner))?;
        }
    }
    if !record { return Ok(()); }
    #[cfg(test)]
    if FAIL_DOCS_HISTORY.with(|flag| flag.replace(false)) {
        return Err(CoreError::HistoryFailed);
    }
    core::history_append(root, &serde_json::json!({"verb": "docs-default", "uid": uid, "always": always, "result": "ok"}))
        .map_err(|_| CoreError::HistoryFailed)?;
    Ok(())
}

fn directory(root: &Path) -> Result<File, CoreError> {
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(root.join(DIR))?;
    let meta = dir.metadata()?;
    // The test root is owned by the test user; production requires root.
    let owner = if root == Path::new("/") { 0 } else { nix::unistd::geteuid().as_raw() };
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o022 != 0 { return Err(CoreError::Invalid("unsafe configuration directory")); }
    Ok(dir)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rollback { None, Restored, Failed }
impl Rollback {
    fn as_str(self) -> &'static str {
        match self { Self::None => "none", Self::Restored => "restored", Self::Failed => "failed" }
    }
}

#[derive(Debug)]
enum AutoUpdateError {
    InvalidRequest,
    TamperedConfig,
    AliasResolutionFailed,
    SetFailed { rollback: Rollback, history_failed: bool },
    ResetFailed { primary: &'static str, history_failed: bool },
    HistoryFailed { rollback: Option<Rollback> },
    Other(CoreError),
}
impl From<CoreError> for AutoUpdateError { fn from(e: CoreError) -> Self { Self::Other(e) } }
impl From<io::Error> for AutoUpdateError { fn from(e: io::Error) -> Self { Self::Other(e.into()) } }
impl From<Errno> for AutoUpdateError { fn from(e: Errno) -> Self { Self::Other(e.into()) } }

fn primary_message(err: &AutoUpdateError) -> &'static str {
    match err {
        AutoUpdateError::InvalidRequest => "Invalid request",
        AutoUpdateError::TamperedConfig => "tampered configuration",
        AutoUpdateError::AliasResolutionFailed => "alias resolution failed",
        AutoUpdateError::Other(CoreError::Invalid(msg)) => msg,
        _ => "Operation failed",
    }
}

fn user_message(err: &AutoUpdateError) -> &'static str {
    match err {
        AutoUpdateError::InvalidRequest => "Invalid request",
        AutoUpdateError::TamperedConfig => "tampered configuration",
        AutoUpdateError::AliasResolutionFailed => "alias resolution failed",
        AutoUpdateError::SetFailed { rollback, .. } => match rollback {
            Rollback::Restored => "operation failed; previous state restored",
            Rollback::Failed => "operation failed; rollback failed",
            Rollback::None => "Operation failed",
        },
        AutoUpdateError::ResetFailed { primary, .. } => primary,
        AutoUpdateError::HistoryFailed { rollback: None } => "Operation completed but history could not be saved",
        AutoUpdateError::HistoryFailed { rollback: Some(Rollback::Restored) } => "history failed; previous state restored",
        AutoUpdateError::HistoryFailed { rollback: Some(Rollback::Failed | Rollback::None) } => "history failed; rollback failed",
        AutoUpdateError::Other(CoreError::Invalid(message)) => message,
        AutoUpdateError::Other(_) => "Operation failed",
    }
}

fn mode(dir: &File) -> Result<Mode, AutoUpdateError> {
    match readlinkat(dir, LINK) {
        Ok(target) if target == SECURITY => Ok(Mode::Security),
        Ok(target) if target == ALL => Ok(Mode::All),
        Err(Errno::ENOENT) => Ok(Mode::Off),
        Ok(_) | Err(Errno::EINVAL) => Err(AutoUpdateError::TamperedConfig),
        Err(e) => Err(e.into()),
    }
}
fn replace(dir: &File, desired: Mode) -> Result<(), CoreError> {
    if let Some(target) = desired.target() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| CoreError::Invalid("clock error"))?;
        // symlinkat fails with EEXIST and never follows an existing temporary name.
        let mut temp = None;
        for n in 0..32u8 {
            let name = format!(".autoupdate-{}-{}-{n}", std::process::id(), now.as_nanos());
            match symlinkat(target, dir, name.as_str()) {
                Ok(()) => { temp = Some(name); break; },
                Err(Errno::EEXIST) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let name = temp.ok_or(CoreError::Invalid("temporary name unavailable"))?;
        if let Err(e) = renameat(dir, name.as_str(), dir, LINK) {
            if unlinkat(dir, name.as_str(), UnlinkatFlags::NoRemoveDir).is_err() { return Err(CoreError::Invalid("temporary symlink cleanup failed")); }
            return Err(e.into());
        }
    } else {
        match unlinkat(dir, LINK, UnlinkatFlags::NoRemoveDir) { Ok(()) | Err(Errno::ENOENT) => (), Err(e) => return Err(e.into()) }
    }
    dir.sync_all()?;
    Ok(())
}
fn enabled(runner: &dyn Runner, unit: &'static str) -> Result<bool, AutoUpdateError> {
    let out = runner.run(core::SYSTEMCTL, &["is-enabled".into(), unit.into()], None, TIMEOUT)?;
    match (out.status.code(), out.stdout.as_slice()) {
        (Some(0), b"alias\n") if unit == STOCK_COMPAT => {
            let target = runner.run(core::SYSTEMCTL, &["show".into(), "-p".into(), "Id".into(), "--value".into(), unit.into()], None, TIMEOUT)
                .map_err(|_| AutoUpdateError::AliasResolutionFailed)?;
            let bytes = target.stdout.as_slice();
            if !target.status.success() || bytes.len() < 2 || bytes.len() > 257 || !bytes.ends_with(b"\n")
                || !bytes[..bytes.len()-1].iter().all(|b| b.is_ascii_alphanumeric() || b"@._:-".contains(b))
                || !bytes[..bytes.len()-1].ends_with(b".timer") || &bytes[..bytes.len()-1] != STOCK.as_bytes() {
                return Err(AutoUpdateError::AliasResolutionFailed);
            }
            // STOCK is checked directly in every STOCK_TIMERS traversal, regardless of order.
            Ok(false)
        },
        (Some(0), b"enabled\n") => Ok(true),
        (Some(1), b"disabled\n") => Ok(false),
        (Some(1), b"masked\n") | (Some(4), b"not-found\n") if STOCK_TIMERS.contains(&unit) => Ok(false),
        _ => Err(AutoUpdateError::Other(CoreError::Invalid("cannot determine timer state"))),
    }
}
fn timer(runner: &dyn Runner, on: bool) -> Result<(), CoreError> {
    let action = if on { "enable" } else { "disable" };
    let out = runner.run(core::SYSTEMCTL, &[action.into(), "--now".into(), TIMER.into()], None, TIMEOUT)?;
    if out.status.success() { Ok(()) } else { Err(CoreError::Invalid("timer operation failed")) }
}
fn disable_stock(runner: &dyn Runner) -> Result<(), AutoUpdateError> {
    for unit in STOCK_TIMERS {
        if enabled(runner, unit)? {
            let out = runner.run(core::SYSTEMCTL, &["disable".into(), "--now".into(), unit.into()], None, TIMEOUT)?;
            if !out.status.success() || enabled(runner, unit)? {
                return Err(AutoUpdateError::Other(CoreError::Invalid("stock timer operation failed")));
            }
        }
    }
    Ok(())
}
fn last(root: &Path) -> Result<serde_json::Value, CoreError> {
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(root.join("run/avalonos-autoupdate/status.json")) {
        Ok(file) => file, Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(serde_json::Value::Null), Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    let owner = if root == Path::new("/") { 0 } else { nix::unistd::geteuid().as_raw() };
    if !meta.is_file() || meta.uid() != owner || meta.nlink() != 1 || meta.mode() & 0o022 != 0 { return Err(CoreError::Invalid("unsafe status")); }
    let mut data = Vec::new(); file.take(65537).read_to_end(&mut data)?;
    if data.len() > 65536 { return Err(CoreError::Invalid("status too large")); }
    serde_json::from_slice(&data).map_err(|_| CoreError::Invalid("invalid status"))
}
// Only fixed labels and validated Mode names enter this diagnostic.
struct FailureContext { step: &'static str, from: &'static str, to: &'static str, rollback: Rollback, outcome: Option<serde_json::Value> }
impl FailureContext {
    fn new() -> Self { Self { step: "read-mode", from: "unknown", to: "unknown", rollback: Rollback::None, outcome: None } }
    fn mark<T, E: Into<AutoUpdateError>>(&mut self, step: &'static str, result: Result<T, E>) -> Result<T, AutoUpdateError> {
        self.step = step;
        result.map_err(|e| {
            let err = e.into();
            if matches!(err, AutoUpdateError::AliasResolutionFailed) { self.step = "alias-resolve"; }
            err
        })
    }
}
trait LogSink { fn log(&self, message: &str); }
struct SystemLog;
fn write_log(message: &str, writer: &mut dyn Write, journal: impl FnOnce(&str)) {
    // Replace all control and bidi/line-separator characters to match runner sanitization.
    let clean = core::sanitize_line(message);
    let _ = writeln!(writer, "{clean}");
    journal(&clean);
}
impl LogSink for SystemLog {
    fn log(&self, message: &str) {
        write_log(message, &mut io::stderr().lock(), |clean| {
            if let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() {
                if socket.set_nonblocking(true).is_ok() {
                    let entry = format!("SYSLOG_IDENTIFIER=sc-autoupdate\nPRIORITY=3\nMESSAGE={clean}\n");
                    let _ = socket.send_to(entry.as_bytes(), "/run/systemd/journal/socket");
                }
            }
        });
    }
}
fn report(sink: &dyn LogSink, verb: &str, ctx: &FailureContext, reason: &'static str, history_failed: bool) {
    if history_failed {
        sink.log(&format!(
            "sc-autoupdate: {verb} failed step={} reason={reason} from={} to={} rollback={} history=failed",
            ctx.step, ctx.from, ctx.to, ctx.rollback.as_str()
        ));
    } else {
        sink.log(&format!(
            "sc-autoupdate: {verb} failed step={} reason={reason} from={} to={} rollback={}",
            ctx.step, ctx.from, ctx.to, ctx.rollback.as_str()
        ));
    }
}
fn valid_verb(verb: &str) -> &'static str {
    match verb { "autoupdate-state" => "autoupdate-state", "autoupdate-set" => "autoupdate-set", "autoupdate-reset" => "autoupdate-reset", _ => "unknown" }
}
/// Report failures before request dispatch without including untrusted input.
pub fn entry_failure(verb: &str, step: &'static str, reason: &'static str) {
    let ctx = FailureContext { step, ..FailureContext::new() };
    report(&SystemLog, valid_verb(verb), &ctx, reason, false);
}
fn restore(dir: &File, runner: &dyn Runner, previous: Mode, old_timer: bool) -> bool {
    let link_result = replace(dir, previous);
    let timer_result = timer(runner, old_timer);
    let verified = mode(dir).map(|m| m == previous).unwrap_or(false) && enabled(runner, TIMER).map(|e| e == old_timer).unwrap_or(false);
    link_result.is_ok() && timer_result.is_ok() && verified
}
fn change(root: &Path, runner: &dyn Runner, desired: Mode, uid: u32, ctx: &mut FailureContext, snapshot: Option<(Mode, bool)>, record: bool) -> Result<serde_json::Value, AutoUpdateError> {
    ctx.to = desired.name();
    let dir = ctx.mark("directory", directory(root))?;
    let (previous, old_timer) = match snapshot {
        Some(snapshot) => snapshot,
        None => (ctx.mark("read-mode", mode(&dir))?, ctx.mark("timer-state", enabled(runner, TIMER))?),
    };
    ctx.from = previous.name();
    let operation = (|| -> Result<(), AutoUpdateError> {
        ctx.mark("disable-stock", disable_stock(runner))?;
        ctx.mark("replace-link", replace(&dir, desired))?;
        ctx.mark("timer-enable", timer(runner, desired != Mode::Off))?;
        let current = ctx.mark("verify", mode(&dir))?;
        let active = ctx.mark("verify", enabled(runner, TIMER))?;
        if current != desired || active != (desired != Mode::Off) {
            return Err(AutoUpdateError::Other(CoreError::Invalid("verification failed")));
        }
        Ok(())
    })();
    let result = if operation.is_ok() { "ok" } else { "failed" };
    if operation.is_err() {
        ctx.rollback = if restore(&dir, runner, previous, old_timer) { Rollback::Restored } else { Rollback::Failed };
    }
    let history_failed = record && core::history_append(
        root,
        &serde_json::json!({"verb":"autoupdate-set","uid":uid,"from":previous.name(),"to":desired.name(),"result":result}),
    ).is_err();
    if operation.is_err() {
        return Err(AutoUpdateError::SetFailed { rollback: ctx.rollback, history_failed });
    }
    if history_failed {
        ctx.rollback = if restore(&dir, runner, previous, old_timer) { Rollback::Restored } else { Rollback::Failed };
        ctx.step = "history";
        return Err(AutoUpdateError::HistoryFailed { rollback: Some(ctx.rollback) });
    }
    Ok(serde_json::json!({"mode":desired.name()}))
}
fn reset(root: &Path, runner: &dyn Runner, uid: u32, ctx: &mut FailureContext, snapshot: Option<Option<Mode>>, record: bool) -> Result<serde_json::Value, AutoUpdateError> {
    ctx.to = "off";
    let dir = ctx.mark("directory", directory(root))?;
    let previous = match snapshot.map(|m| m.ok_or(AutoUpdateError::TamperedConfig)).unwrap_or_else(|| ctx.mark("read-mode", mode(&dir))) {
        Ok(m) => { ctx.from = m.name(); m.name() },
        Err(AutoUpdateError::TamperedConfig) => { ctx.from = "tampered"; "tampered" },
        Err(e) => return Err(e),
    };
    let operation = (|| -> Result<(), AutoUpdateError> {
        ctx.mark("replace-link", replace(&dir, Mode::Off))?;
        ctx.mark("timer-enable", timer(runner, false))?;
        ctx.mark("disable-stock", disable_stock(runner))?;
        let current = ctx.mark("verify", mode(&dir))?;
        let own = ctx.mark("verify", enabled(runner, TIMER))?;
        let stock = ctx.mark("verify", enabled(runner, STOCK))?;
        let compat = ctx.mark("verify", enabled(runner, STOCK_COMPAT))?;
        if current != Mode::Off || own || stock || compat {
            return Err(AutoUpdateError::Other(CoreError::Invalid("verification failed")));
        }
        Ok(())
    })();
    let result = if operation.is_ok() { "ok" } else { "failed" };
    let history_failed = record && core::history_append(
        root,
        &serde_json::json!({"verb":"autoupdate-reset", "uid":uid, "from":previous, "to":"off", "result":result}),
    ).is_err();
    if let Err(err) = operation {
        return Err(AutoUpdateError::ResetFailed { primary: primary_message(&err), history_failed });
    }
    if history_failed {
        ctx.step = "history";
        return Err(AutoUpdateError::HistoryFailed { rollback: None });
    }
    Ok(serde_json::json!({"mode":"off"}))
}
fn docs_snapshot(root: &Path) -> Result<Option<(Vec<u8>, u32)>, CoreError> {
    docs_config_read(root)
}
fn docs_matches(root: &Path, snapshot: &Option<(Vec<u8>, u32)>) -> bool {
    match (docs_config_read(root), snapshot) {
        (Ok(Some(have)), Some(want)) => &have == want,
        (Ok(None), None) => true,
        _ => false,
    }
}
fn sync_docs_parent(parent: &Path) -> io::Result<()> {
    // FIO45-C: a parent swapped for a symlink must not be followed. ERR33-C: sync failure fails the rollback.
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(parent)?;
    if !dir.metadata()?.is_dir() {
        return Err(io::Error::other("docs parent is not a directory"));
    }
    #[cfg(test)]
    if FAIL_DOCS_PARENT_SYNC.with(|flag| flag.replace(false)) {
        return Err(io::Error::other("injected docs parent sync failure"));
    }
    dir.sync_all()
}
fn restore_docs(root: &Path, snapshot: &Option<(Vec<u8>, u32)>) -> bool {
    let path = Path::new(DOCS_CONFIG);
    let target = root.join(DOCS_CONFIG.trim_start_matches('/'));
    match snapshot {
        Some((bytes, mode)) => {
            if docs_matches(root, snapshot) { return true; }
            if core::write_config_atomic(root, path, bytes, *mode).is_err() { return false; }
            docs_matches(root, snapshot)
        }
        None => {
            if docs_matches(root, snapshot) { return true; }
            if fs::remove_file(&target).is_err() { return false; }
            let Some(parent) = target.parent() else { return false; };
            if sync_docs_parent(parent).is_err() { return false; }
            docs_matches(root, snapshot)
        }
    }
}
fn observed_mode(root: &Path) -> Option<Mode> {
    directory(root).ok().and_then(|dir| mode(&dir).ok())
}
fn timer_status(runner: &dyn Runner) -> Option<bool> {
    // ERR33-C: a failed is-enabled query is unknown, not disabled.
    enabled(runner, TIMER).ok()
}
fn batch_outcome(message: &'static str, mode_name: &'static str, timer_enabled: Option<bool>, docs: serde_json::Value, mode_result: &'static str, docs_result: &'static str) -> serde_json::Value {
    serde_json::json!({"message": message, "mode": mode_name, "timer_enabled": timer_enabled, "docs": docs, "mode_result": mode_result, "docs_result": docs_result})
}
fn reject_unsafe_docs(root: &Path, runner: &dyn Runner, ctx: &mut FailureContext) -> AutoUpdateError {
    ctx.step = "docs-default";
    ctx.rollback = Rollback::None;
    let actual = observed_mode(root);
    ctx.outcome = Some(batch_outcome("unsafe docs config", actual.map(Mode::name).unwrap_or("unknown"), timer_status(runner), serde_json::json!({"error": "invalid-config"}), if actual.is_some() { "unchanged" } else { "failed" }, "failed"));
    AutoUpdateError::Other(CoreError::Invalid("unsafe docs config"))
}
fn observe_mode_error(root: &Path, runner: &dyn Runner, previous: Option<Mode>, error: AutoUpdateError, ctx: &mut FailureContext) -> Result<serde_json::Value, AutoUpdateError> {
    let actual = observed_mode(root);
    let mode_result = if previous.is_some() && actual == previous { "unchanged" } else { "failed" };
    ctx.outcome = Some(batch_outcome(user_message(&error), actual.map(Mode::name).unwrap_or("unknown"), timer_status(runner), docs_state(root), mode_result, "unchanged"));
    Err(error)
}
fn rollback_docs_failure(root: &Path, runner: &dyn Runner, previous: Option<Mode>, old_timer: bool, snapshot: &Option<(Vec<u8>, u32)>, history: bool, verb: &'static str, to: &'static str, uid: u32, ctx: &mut FailureContext) -> Result<serde_json::Value, AutoUpdateError> {
    let mode_ok = match (previous, directory(root)) {
        (Some(prev), Ok(dir)) => restore(&dir, runner, prev, old_timer),
        _ => false,
    };
    let docs_ok = restore_docs(root, snapshot);
    let message = match (history, mode_ok && docs_ok) {
        (true, true) => "history failed; previous state restored",
        (true, false) => "history failed; rollback failed",
        (false, true) => "docs failed; previous mode restored",
        (false, false) => "docs failed; rollback failed",
    };
    let actual = observed_mode(root);
    ctx.from = previous.map(Mode::name).unwrap_or("unknown");
    ctx.to = to;
    ctx.step = if history { "history" } else { "docs-default" };
    ctx.rollback = if mode_ok && docs_ok { Rollback::Restored } else { Rollback::Failed };
    let history_failed = core::history_append(root, &serde_json::json!({"verb": verb, "uid": uid, "from": ctx.from, "to": to, "result": "failed", "rollback": ctx.rollback.as_str()})).is_err();
    ctx.outcome = Some(batch_outcome(message, actual.map(Mode::name).unwrap_or("unknown"), timer_status(runner), docs_state(root), if mode_ok { "restored" } else { "rollback-failed" }, if docs_ok { "restored" } else { "failed" }));
    if history || history_failed {
        if let Some(outcome) = ctx.outcome.as_mut() { outcome["history_failed"] = serde_json::json!(true); }
        Err(AutoUpdateError::HistoryFailed { rollback: Some(ctx.rollback) })
    } else {
        Err(AutoUpdateError::Other(CoreError::Invalid(message)))
    }
}
fn finish_reset_error(root: &Path, runner: &dyn Runner, previous: Option<Mode>, old_timer: bool, snapshot: &Option<(Vec<u8>, u32)>, error: AutoUpdateError, ctx: &mut FailureContext) -> Result<serde_json::Value, AutoUpdateError> {
    let history = matches!(error, AutoUpdateError::HistoryFailed { .. });
    let mode_ok = if let Some(prev) = previous {
        directory(root).ok().is_some_and(|dir| restore(&dir, runner, prev, old_timer))
    } else {
        false
    };
    let already = docs_matches(root, snapshot);
    let docs_ok = if already { true } else { restore_docs(root, snapshot) };
    let docs_result = if !docs_ok { "failed" } else if already { "unchanged" } else { "restored" };
    let actual = observed_mode(root);
    let mode_result = if previous.is_none() {
        if actual == Some(Mode::Off) { "ok" } else { "failed" }
    } else if mode_ok { "restored" } else { "rollback-failed" };
    let restored = previous.is_some() && mode_ok && docs_ok;
    let message = match (history, restored) {
        (true, true) => "history failed; previous state restored",
        (true, false) => "history failed; rollback failed",
        (false, true) => "operation failed; previous state restored",
        (false, false) => "operation failed; rollback failed",
    };
    let from = match previous { Some(prev) => prev.name(), None if ctx.from == "tampered" => "tampered", None => "unknown" };
    ctx.from = from;
    ctx.to = "off";
    if history { ctx.step = "history"; }
    ctx.rollback = if restored { Rollback::Restored } else { Rollback::Failed };
    ctx.outcome = Some(batch_outcome(message, actual.map(Mode::name).unwrap_or("unknown"), timer_status(runner), docs_state(root), mode_result, docs_result));
    Err(error)
}
fn annotate_batch(detail: &mut serde_json::Value, timer_enabled: bool, docs_enabled: bool) {
    detail["docs"] = serde_json::json!({"enabled": docs_enabled});
    detail["docs_result"] = serde_json::json!("ok");
    detail["mode_result"] = serde_json::json!("ok");
    detail["timer_enabled"] = serde_json::json!(timer_enabled);
}
fn batch_snapshot(root: &Path, runner: &dyn Runner, allow_tampered: bool, ctx: &mut FailureContext) -> Result<(Option<Mode>, bool), AutoUpdateError> {
    let dir = ctx.mark("directory", directory(root))?;
    let previous = match ctx.mark("read-mode", mode(&dir)) {
        Ok(value) => Some(value),
        Err(AutoUpdateError::TamperedConfig) if allow_tampered => None,
        Err(error) => return Err(error),
    };
    let old_timer = ctx.mark("timer-state", enabled(runner, TIMER))?;
    Ok((previous, old_timer))
}
fn batch_history(root: &Path, uid: u32, verb: &str, from: &str, to: &str, result: &str) -> Result<(), CoreError> {
    #[cfg(test)]
    if FAIL_DOCS_HISTORY.with(|flag| flag.replace(false)) { return Err(CoreError::HistoryFailed); }
    core::history_append(root, &serde_json::json!({"verb":verb,"uid":uid,"from":from,"to":to,"result":result}))
}
fn set_with_docs(root: &Path, runner: &dyn Runner, desired: Mode, always: bool, uid: u32, ctx: &mut FailureContext) -> Result<serde_json::Value, AutoUpdateError> {
    let snapshot = match docs_snapshot(root) { Ok(value) => value, Err(_) => return Err(reject_unsafe_docs(root, runner, ctx)) };
    let (previous, old_timer) = batch_snapshot(root, runner, false, ctx)?;
    let prev = previous.ok_or(AutoUpdateError::TamperedConfig)?;
    match change(root, runner, desired, uid, ctx, Some((prev, old_timer)), false) {
        Ok(mut detail) => {
            if set_docs_default(root, runner, always, uid, false).is_err() {
                return rollback_docs_failure(root, runner, previous, old_timer, &snapshot, false, "autoupdate-set", desired.name(), uid, ctx);
            }
            if batch_history(root, uid, "autoupdate-set", prev.name(), desired.name(), "ok").is_err() {
                return rollback_docs_failure(root, runner, previous, old_timer, &snapshot, true, "autoupdate-set", desired.name(), uid, ctx);
            }
            annotate_batch(&mut detail, desired != Mode::Off, always); Ok(detail)
        },
        Err(error) => {
            if batch_history(root, uid, "autoupdate-set", prev.name(), desired.name(), "failed").is_err() {
                ctx.step = "history";
                return Err(AutoUpdateError::HistoryFailed { rollback: Some(ctx.rollback) });
            }
            observe_mode_error(root, runner, previous, error, ctx)
        }
    }
}
fn reset_with_docs(root: &Path, runner: &dyn Runner, uid: u32, ctx: &mut FailureContext) -> Result<serde_json::Value, AutoUpdateError> {
    let snapshot = match docs_snapshot(root) { Ok(value) => value, Err(_) => return Err(reject_unsafe_docs(root, runner, ctx)) };
    let (previous, old_timer) = batch_snapshot(root, runner, true, ctx)?;
    let from = previous.map(Mode::name).unwrap_or("tampered");
    match reset(root, runner, uid, ctx, Some(previous), false) {
        Ok(mut detail) => {
            if set_docs_default(root, runner, false, uid, false).is_err() {
                return rollback_docs_failure(root, runner, previous, old_timer, &snapshot, false, "autoupdate-reset", "off", uid, ctx);
            }
            if batch_history(root, uid, "autoupdate-reset", from, "off", "ok").is_err() {
                return rollback_docs_failure(root, runner, previous, old_timer, &snapshot, true, "autoupdate-reset", "off", uid, ctx);
            }
            annotate_batch(&mut detail, false, false); Ok(detail)
        },
        Err(error) => {
            let result = finish_reset_error(root, runner, previous, old_timer, &snapshot, error, ctx);
            if batch_history(root, uid, "autoupdate-reset", from, "off", "failed").is_err() {
                if let Some(outcome) = ctx.outcome.as_mut() { outcome["history_failed"] = serde_json::json!(true); }
                return Err(AutoUpdateError::HistoryFailed { rollback: Some(ctx.rollback) });
            }
            result
        }
    }
}
fn perform(root: &Path, runner: &dyn Runner, verb: &str, request: serde_json::Value, uid: u32, ctx: &mut FailureContext) -> Result<serde_json::Value, AutoUpdateError> {
    ctx.step = "parse-request";
    match verb {
        "autoupdate-state" => {
            let _: Empty = serde_json::from_value(request).map_err(|_| AutoUpdateError::InvalidRequest)?;
            let dir = ctx.mark("directory", directory(root))?;
            let current = ctx.mark("read-mode", mode(&dir))?; ctx.from = current.name(); ctx.to = current.name();
            let own = ctx.mark("timer-state", enabled(runner, TIMER))?;
            let stock = ctx.mark("timer-state", enabled(runner, STOCK))?;
            let compat = ctx.mark("timer-state", enabled(runner, STOCK_COMPAT))?;
            let last = ctx.mark("read-status", last(root))?;
            let docs = docs_state(root);
            Ok(serde_json::json!({"mode":current.name(), "timer_enabled":own, "stock_timer_enabled":stock | compat, "last":last, "docs":docs}))
        },
        "autoupdate-set" => {
            let req: Set = serde_json::from_value(request).map_err(|_| AutoUpdateError::InvalidRequest)?;
            let desired = match req.mode.as_str() { "off" => Mode::Off, "security" => Mode::Security, "all" => Mode::All, _ => return Err(AutoUpdateError::InvalidRequest) };
            if let Some(always) = req.docs_always {
                set_with_docs(root, runner, desired, always, uid, ctx)
            } else {
                change(root, runner, desired, uid, ctx, None, true)
            }
        },
        "autoupdate-reset" => {
            let req: Reset = serde_json::from_value(request).map_err(|_| AutoUpdateError::InvalidRequest)?;
            if req.docs_always == Some(true) { return Err(AutoUpdateError::InvalidRequest); }
            if req.docs_always == Some(false) {
                reset_with_docs(root, runner, uid, ctx)
            } else {
                reset(root, runner, uid, ctx, None, true)
            }
        },
        _ => Err(AutoUpdateError::InvalidRequest),
    }
}
fn dispatch_with_sink(root: &Path, runner: &dyn Runner, verb: &str, request: serde_json::Value, uid: u32, sink: &dyn LogSink) -> (i32, serde_json::Value) {
    let mut ctx = FailureContext::new();
    match perform(root, runner, verb, request, uid, &mut ctx) {
        Ok(detail) => (core::EXIT_OK, detail),
        Err(err) => {
            let (reason, history_failed) = match &err {
                AutoUpdateError::InvalidRequest => ("invalid-request", false),
                AutoUpdateError::HistoryFailed { .. } => ("history-failed", true),
                AutoUpdateError::SetFailed { history_failed, .. }
                | AutoUpdateError::ResetFailed { history_failed, .. } => ("operation-failed", *history_failed),
                AutoUpdateError::TamperedConfig
                | AutoUpdateError::AliasResolutionFailed
                | AutoUpdateError::Other(_) => ("operation-failed", false),
            };
            report(sink, valid_verb(verb), &ctx, reason, history_failed);
            if let Some(detail) = ctx.outcome.take() {
                return (core::EXIT_FAIL, detail);
            }
            match err {
                AutoUpdateError::InvalidRequest => (core::EXIT_INVALID, serde_json::json!({"message":"Invalid request"})),
                AutoUpdateError::TamperedConfig => (core::EXIT_FAIL, serde_json::json!({"message":"tampered configuration"})),
                AutoUpdateError::AliasResolutionFailed => (core::EXIT_FAIL, serde_json::json!({"message":"alias resolution failed"})),
                AutoUpdateError::SetFailed { rollback, history_failed } => {
                    let message = match rollback {
                        Rollback::Restored => "operation failed; previous state restored",
                        Rollback::Failed => "operation failed; rollback failed",
                        Rollback::None => "Operation failed",
                    };
                    if history_failed {
                        (core::EXIT_FAIL, serde_json::json!({"message":message,"history_failed":true}))
                    } else {
                        (core::EXIT_FAIL, serde_json::json!({"message":message}))
                    }
                },
                AutoUpdateError::ResetFailed { primary, history_failed } => {
                    if history_failed {
                        (core::EXIT_FAIL, serde_json::json!({"message":primary,"history_failed":true}))
                    } else {
                        (core::EXIT_FAIL, serde_json::json!({"message":primary}))
                    }
                },
                AutoUpdateError::HistoryFailed { rollback: None } => (core::EXIT_FAIL, serde_json::json!({"code":"history-failed","message":"Operation completed but history could not be saved"})),
                AutoUpdateError::HistoryFailed { rollback: Some(Rollback::Restored) } => (core::EXIT_FAIL, serde_json::json!({"message":"history failed; previous state restored"})),
                AutoUpdateError::HistoryFailed { rollback: Some(Rollback::Failed | Rollback::None) } => (core::EXIT_FAIL, serde_json::json!({"message":"history failed; rollback failed"})),
                AutoUpdateError::Other(CoreError::Invalid(message)) => (core::EXIT_FAIL, serde_json::json!({"message":message})),
                AutoUpdateError::Other(_) => (core::EXIT_FAIL, serde_json::json!({"message":"Operation failed"})),
            }
        }
    }
}
pub fn dispatch(root: &Path, runner: &dyn Runner, verb: &str, request: serde_json::Value, uid: u32) -> (i32, serde_json::Value) {
    dispatch_with_sink(root, runner, verb, request, uid, &SystemLog)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{ExitStatus, Output};

    struct Fake { on: Cell<bool>, stock: Cell<bool>, compat: Cell<bool>, fail_next: Cell<bool> }
    impl Fake { fn new() -> Self { Self { on: Cell::new(false), stock: Cell::new(false), compat: Cell::new(false), fail_next: Cell::new(false) } } }
    impl Runner for Fake {
        fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
            assert_eq!(program, core::SYSTEMCTL);
            let (code, stdout) = if args[0] == "is-enabled" {
                if match args[1].as_str() { TIMER => self.on.get(), STOCK => self.stock.get(), STOCK_COMPAT => self.compat.get(), _ => false } { (0, b"enabled\n".to_vec()) } else { (1, b"disabled\n".to_vec()) }
            } else if self.fail_next.replace(false) { (1, vec![]) }
            else { match args[2].as_str() { TIMER => self.on.set(args[0] == "enable"), STOCK => self.stock.set(args[0] == "enable"), STOCK_COMPAT => self.compat.set(args[0] == "enable"), _ => unreachable!() }; (0, vec![]) };
            Ok(Output { status: ExitStatus::from_raw(code << 8), stdout, stderr: vec![] })
        }
    }
    fn root() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(DIR)).unwrap();
        fs::create_dir_all(root.path().join("var/lib/avalonos")).unwrap();
        root
    }
    fn set(root: &Path, fake: &Fake, value: &str) -> (i32, serde_json::Value) {
        dispatch(root, fake, "autoupdate-set", serde_json::json!({"mode":value}), 1000)
    }
    struct Alias { target: Vec<u8>, status: i32, unit: &'static str }
    impl Runner for Alias {
        fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
            assert_eq!(program, core::SYSTEMCTL); assert_eq!(timeout, TIMEOUT);
            if args[0] == "is-enabled" {
                assert_eq!(args[1], self.unit);
                Ok(Output { status: ExitStatus::from_raw(0), stdout: b"alias\n".to_vec(), stderr: vec![] })
            } else {
                assert_eq!(args, &["show", "-p", "Id", "--value", self.unit]);
                Ok(Output { status: ExitStatus::from_raw(self.status << 8), stdout: self.target.clone(), stderr: vec![] })
            }
        }
    }
    #[test] fn alias_target_is_strictly_checked() {
        let fixture = |target: Vec<u8>, status| Alias { target, status, unit: STOCK_COMPAT };
        assert!(!enabled(&fixture(b"dnf5-automatic.timer\n".to_vec(), 0), STOCK_COMPAT).unwrap());
        for target in [b"other.timer\n".to_vec(), b"dnf5-automatic.timer\nextra\n".to_vec(), b"dnf5-automatic.timer".to_vec(), b"dnf5-automatic.timer\0\n".to_vec(), vec![b'a'; 258], vec![0xff, b'\n']] {
            assert!(enabled(&fixture(target, 0), STOCK_COMPAT).is_err());
        }
        assert!(enabled(&fixture(b"dnf5-automatic.timer\n".to_vec(), 1), STOCK_COMPAT).is_err());
        let recursive = Alias { target: b"dnf5-automatic.timer\n".to_vec(), status: 0, unit: STOCK };
        assert!(enabled(&recursive, STOCK).is_err());
        let own = Alias { target: b"dnf5-automatic.timer\n".to_vec(), status: 0, unit: TIMER };
        assert!(enabled(&own, TIMER).is_err());
        struct Timeout;
        impl Runner for Timeout {
            fn run(&self, _: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                if args[0] == "show" { return Err(CoreError::Invalid("timeout")); }
                Ok(Output { status: ExitStatus::from_raw(0), stdout: b"alias\n".to_vec(), stderr: vec![] })
            }
        }
        assert!(enabled(&Timeout, STOCK_COMPAT).is_err());
    }
    #[test] fn disable_stock_checks_target_and_does_not_disable_alias() {
        struct StockAlias { target_enabled: Cell<bool>, target_checks: Cell<u32> }
        impl Runner for StockAlias {
            fn run(&self, _: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                let (code, output): (i32, &[u8]) = match args[0].as_str() {
                    "is-enabled" if args[1] == STOCK => { self.target_checks.set(self.target_checks.get() + 1); if self.target_enabled.get() { (0, b"enabled\n") } else { (1, b"disabled\n") } },
                    "is-enabled" if args[1] == STOCK_COMPAT => (0, b"alias\n"),
                    "show" => (0, b"dnf5-automatic.timer\n"),
                    "disable" if args[2] == STOCK => { self.target_enabled.set(false); (0, b"") },
                    _ => return Err(CoreError::Invalid("unexpected command")),
                };
                Ok(Output { status: ExitStatus::from_raw(code << 8), stdout: output.to_vec(), stderr: vec![] })
            }
        }
        let fake = StockAlias { target_enabled: Cell::new(true), target_checks: Cell::new(0) };
        assert!(disable_stock(&fake).is_ok());
        assert!(!fake.target_enabled.get()); assert_eq!(fake.target_checks.get(), 2);
    }
    #[test] fn failure_log_contains_step_and_rollback() {
        use std::cell::RefCell;
        struct Capture(RefCell<Vec<String>>);
        impl LogSink for Capture { fn log(&self, message: &str) { self.0.borrow_mut().push(message.to_string()); } }
        let root = root(); let fake = Fake::new(); let sink = Capture(RefCell::new(Vec::new()));
        fake.fail_next.set(true);
        assert_eq!(dispatch_with_sink(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode":"security"}), 1, &sink).0, core::EXIT_FAIL);
        assert!(sink.0.borrow().iter().any(|m| m.contains("step=timer-enable") && m.contains("from=off to=security rollback=restored")));
    }
    struct Capture(std::cell::RefCell<Vec<String>>);
    impl LogSink for Capture { fn log(&self, message: &str) { self.0.borrow_mut().push(message.to_string()); } }
    fn capture() -> Capture { Capture(std::cell::RefCell::new(Vec::new())) }
    struct AliasRunner { stock: bool, valid: bool, fail_actions: bool }
    impl Runner for AliasRunner {
        fn run(&self, _: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
            let (code, out): (i32, &[u8]) = match args[0].as_str() {
                "show" => (0, if self.valid { b"dnf5-automatic.timer\n" } else { b"other.timer\n" }),
                "is-enabled" if args[1] == STOCK_COMPAT => (0, b"alias\n"),
                "is-enabled" if args[1] == STOCK && self.stock => (0, b"enabled\n"),
                "is-enabled" => (1, b"disabled\n"),
                _ if self.fail_actions => (1, b""),
                _ => (0, b""),
            };
            Ok(Output { status: ExitStatus::from_raw(code << 8), stdout: out.to_vec(), stderr: vec![] })
        }
    }
    #[test] fn sink_survives_broken_stderr_and_sanitizes() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> { Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")) }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }
        let mut sent = String::new();
        write_log("one\ntwo\0three\rfour", &mut Broken, |m| sent = m.to_string());
        assert_eq!(sent, "one?two?three?four");

        // B13: all control and bidi/line-separator characters match runner's sanitize_line.
        let mut dirty = String::from("a\x00\x07\x1b[31m\t\x7f\u{0085}\u{061c}\u{200e}\u{200f}\u{2028}\u{202e}\u{2066}\u{206f}z");
        let mut sent2 = String::new();
        write_log(&dirty, &mut Broken, |m| sent2 = m.to_string());
        assert_eq!(sent2, "a???[31m??????????z");
        assert!(!sent2.chars().any(|c| c.is_control() || matches!(c as u32, 0x061c | 0x200e..=0x200f | 0x2028..=0x202e | 0x2066..=0x206f)));
        dirty.clear();
        for cp in [0x061cu32, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x2066, 0x2069, 0x206f] {
            dirty.push(char::from_u32(cp).unwrap());
        }
        let mut sent3 = String::new();
        write_log(&dirty, &mut Broken, |m| sent3 = m.to_string());
        assert_eq!(sent3, "??????????");
    }
    #[test] fn diagnostic_validation_and_reset_are_single_lines() {
        let root = root(); let fake = Fake::new();
        for (verb, request) in [("autoupdate-set", serde_json::json!({"mode":"bad"})), ("autoupdate-state", serde_json::json!({"extra":1})), ("bad\nverb", serde_json::json!({}))] {
            let sink = capture();
            assert_eq!(dispatch_with_sink(root.path(), &fake, verb, request, 1, &sink).0, core::EXIT_INVALID);
            let lines = sink.0.borrow(); assert_eq!(lines.len(), 1);
            assert!(lines[0].contains("step=parse-request reason=invalid-request"));
            assert!(lines[0].contains("rollback=none"));
            assert!(lines[0].contains(valid_verb(verb)));
        }
        symlink("/tmp/other", root.path().join(DIR).join(LINK)).unwrap();
        fake.fail_next.set(true); let sink = capture();
        assert_eq!(dispatch_with_sink(root.path(), &fake, "autoupdate-reset", serde_json::json!({}), 1, &sink).0, core::EXIT_FAIL);
        let lines = sink.0.borrow(); assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("autoupdate-reset failed step=timer-enable reason=operation-failed from=tampered to=off rollback=none"));
    }
    #[test] fn alias_dispatch_logs_and_state() {
        let root = root();
        for stock in [false, true] {
            let runner = AliasRunner { stock, valid: true, fail_actions: false }; let sink = capture();
            let (code, state) = dispatch_with_sink(root.path(), &runner, "autoupdate-state", serde_json::json!({}), 1, &sink);
            assert_eq!(code, core::EXIT_OK); assert_eq!(state["stock_timer_enabled"], stock); assert!(sink.0.borrow().is_empty());
        }
        for verb in ["autoupdate-state", "autoupdate-set", "autoupdate-reset"] {
            let runner = AliasRunner { stock: false, valid: false, fail_actions: false }; let sink = capture();
            let request = if verb == "autoupdate-set" { serde_json::json!({"mode":"security"}) } else { serde_json::json!({}) };
            assert_eq!(dispatch_with_sink(root.path(), &runner, verb, request, 1, &sink).0, core::EXIT_FAIL);
            let lines = sink.0.borrow(); assert_eq!(lines.len(), 1); assert!(lines[0].contains(&format!("{verb} failed step=alias-resolve")));
            assert!(lines[0].contains(if verb == "autoupdate-set" { "rollback=restored" } else { "rollback=none" }));
        }
    }
    #[test] fn history_and_operation_failures_keep_primary_failure() {
        // B12: compound failure (operation + rollback + history) emits exactly one log line.
        let root_dir = root(); fs::remove_dir_all(root_dir.path().join("var/lib/avalonos")).unwrap();
        fs::write(root_dir.path().join("var/lib/avalonos"), b"blocked").unwrap();
        let runner = AliasRunner { stock: false, valid: true, fail_actions: true }; let sink = capture();
        let (code, detail) = dispatch_with_sink(root_dir.path(), &runner, "autoupdate-set", serde_json::json!({"mode":"security"}), 1, &sink);
        assert_eq!(code, core::EXIT_FAIL);
        assert_eq!(detail["message"], "operation failed; rollback failed");
        assert_eq!(detail["history_failed"], true);
        assert!(detail.get("code").is_none());
        let lines = sink.0.borrow(); assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("autoupdate-set failed step=timer-enable reason=operation-failed from=off to=security rollback=failed history=failed"));

        // B12: compound failure (history fails after success + rollback fails) emits exactly one log line.
        struct FailRollback { enabled_state: Cell<bool>, fail_disable: bool }
        impl Runner for FailRollback {
            fn run(&self, _: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                let (code, out): (i32, &[u8]) = match args[0].as_str() {
                    "is-enabled" if args[1] == TIMER => if self.enabled_state.get() { (0, b"enabled\n") } else { (1, b"disabled\n") },
                    "is-enabled" => (1, b"disabled\n"),
                    "enable" => { self.enabled_state.set(true); (0, b"") },
                    "disable" if self.fail_disable => (1, b""),
                    "disable" => { self.enabled_state.set(false); (0, b"") },
                    _ => (1, b""),
                };
                Ok(Output { status: ExitStatus::from_raw(code << 8), stdout: out.to_vec(), stderr: vec![] })
            }
        }
        let root2 = root();
        fs::remove_dir_all(root2.path().join("var/lib/avalonos")).unwrap();
        fs::write(root2.path().join("var/lib/avalonos"), b"blocked").unwrap();
        let rb_runner = FailRollback { enabled_state: Cell::new(false), fail_disable: true };
        let sink2 = capture();
        let (code2, detail2) = dispatch_with_sink(root2.path(), &rb_runner, "autoupdate-set", serde_json::json!({"mode":"security"}), 1, &sink2);
        assert_eq!(code2, core::EXIT_FAIL);
        assert_eq!(detail2["message"], "history failed; rollback failed");
        let lines2 = sink2.0.borrow(); assert_eq!(lines2.len(), 1);
        assert!(lines2[0].contains("autoupdate-set failed step=history reason=history-failed from=off to=security rollback=failed"));
    }
    #[test] fn reset_operation_and_history_failure_reports_primary_in_one_line() {
        // B10 + B12: when reset() operation and history append both fail, report primary
        // failure (not history-failed) and emit exactly one log line.
        let root_dir = root();
        fs::remove_dir_all(root_dir.path().join("var/lib/avalonos")).unwrap();
        fs::write(root_dir.path().join("var/lib/avalonos"), b"blocked").unwrap();
        let fake = Fake::new();
        fake.fail_next.set(true);
        let sink = capture();
        let (code, detail) = dispatch_with_sink(root_dir.path(), &fake, "autoupdate-reset", serde_json::json!({}), 1, &sink);
        assert_eq!(code, core::EXIT_FAIL);
        assert_eq!(detail["message"], "timer operation failed");
        assert_eq!(detail["history_failed"], true);
        assert!(detail.get("code").is_none());
        let lines = sink.0.borrow();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("autoupdate-reset failed step=timer-enable reason=operation-failed from=off to=off rollback=none history=failed"));

        // When reset() operation succeeds and only history append fails, keep history-failed code.
        let root_ok = root();
        fs::remove_dir_all(root_ok.path().join("var/lib/avalonos")).unwrap();
        fs::write(root_ok.path().join("var/lib/avalonos"), b"blocked").unwrap();
        let fake_ok = Fake::new();
        let sink_ok = capture();
        let (code_ok, detail_ok) = dispatch_with_sink(root_ok.path(), &fake_ok, "autoupdate-reset", serde_json::json!({}), 1, &sink_ok);
        assert_eq!(code_ok, core::EXIT_FAIL);
        assert_eq!(detail_ok["code"], "history-failed");
        assert_eq!(detail_ok["message"], "Operation completed but history could not be saved");
        let lines_ok = sink_ok.0.borrow();
        assert_eq!(lines_ok.len(), 1);
        assert!(lines_ok[0].contains("autoupdate-reset failed step=history reason=history-failed from=off to=off rollback=none"));
    }
    #[test] fn history_failure_after_success_rolls_back_once() {
        let root = root(); fs::remove_dir_all(root.path().join("var/lib/avalonos")).unwrap();
        fs::write(root.path().join("var/lib/avalonos"), b"blocked").unwrap();
        let fake = Fake::new(); let sink = capture();
        let (code, detail) = dispatch_with_sink(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode":"security"}), 1, &sink);
        assert_eq!(code, core::EXIT_FAIL); assert_eq!(detail["message"], "history failed; previous state restored");
        let lines = sink.0.borrow(); assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("step=history reason=history-failed from=off to=security rollback=restored"));
    }
    #[test] fn invalid_status_logs_read_status() {
        let root = root(); let fake = Fake::new(); let sink = capture();
        fs::create_dir_all(root.path().join("run/avalonos-autoupdate")).unwrap();
        fs::write(root.path().join("run/avalonos-autoupdate/status.json"), b"invalid").unwrap();
        assert_eq!(dispatch_with_sink(root.path(), &fake, "autoupdate-state", serde_json::json!({}), 1, &sink).0, core::EXIT_FAIL);
        let lines = sink.0.borrow(); assert_eq!(lines.len(), 1); assert!(lines[0].contains("step=read-status reason=operation-failed"));
    }
    #[test] fn rejects_abnormal_systemctl_output() {
        struct OutputRunner(i32, &'static [u8]);
        impl Runner for OutputRunner {
            fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                Ok(Output { status: ExitStatus::from_raw(self.0), stdout: self.1.to_vec(), stderr: vec![] })
            }
        }
        for runner in [OutputRunner(9, b"alias\n"), OutputRunner(1 << 8, b"alias\n"), OutputRunner(0, b""), OutputRunner(0, b"\n")] { assert!(enabled(&runner, STOCK_COMPAT).is_err()); }
        for target in [b"".to_vec(), b"\n".to_vec()] { assert!(enabled(&Alias { target, status: 0, unit: STOCK_COMPAT }, STOCK_COMPAT).is_err()); }
    }
    #[test] fn stock_timer_masked_or_missing_is_disabled() {
        struct Stock(i32, &'static [u8]);
        impl Runner for Stock {
            fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                Ok(Output { status: ExitStatus::from_raw(self.0 << 8), stdout: self.1.to_vec(), stderr: vec![] })
            }
        }
        assert!(!enabled(&Stock(1, b"masked\n"), STOCK).unwrap());
        assert!(!enabled(&Stock(4, b"not-found\n"), STOCK).unwrap());
        assert!(enabled(&Stock(4, b"not-found\n"), TIMER).is_err());
    }
    #[test] fn set_and_reset_disable_both_stock_timers() {
        let root = root(); let fake = Fake::new();
        for verb in ["autoupdate-set", "autoupdate-reset"] {
            fake.stock.set(true); fake.compat.set(true);
            let state = dispatch(root.path(), &fake, "autoupdate-state", serde_json::json!({}), 1);
            assert_eq!(state.1["stock_timer_enabled"], true);
            let request = if verb == "autoupdate-set" { serde_json::json!({"mode":"security"}) } else { serde_json::json!({}) };
            assert_eq!(dispatch(root.path(), &fake, verb, request, 1).0, core::EXIT_OK);
            assert!(!fake.stock.get() && !fake.compat.get());
        }
    }
    #[test] fn toggles_reset_and_history() {
        let root = root(); let fake = Fake::new();
        for value in ["security", "all", "off", "security"] {
            let (code, detail) = set(root.path(), &fake, value);
            assert_eq!(code, core::EXIT_OK); assert_eq!(detail["mode"], value);
            let (code, state) = dispatch(root.path(), &fake, "autoupdate-state", serde_json::json!({}), 1000);
            assert_eq!(code, core::EXIT_OK); assert_eq!(state["mode"], value);
            assert_eq!(state["timer_enabled"], value != "off"); assert_eq!(state["stock_timer_enabled"], false); assert!(state["last"].is_null());
        }
        assert_eq!(dispatch(root.path(), &fake, "autoupdate-reset", serde_json::json!({}), 1000).0, core::EXIT_OK);
        assert_eq!(mode(&directory(root.path()).unwrap()).unwrap(), Mode::Off);
        let history = fs::read_to_string(root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        let entries: Vec<serde_json::Value> = history.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(entries.len(), 5); assert_eq!(entries[0], serde_json::json!({"verb":"autoupdate-set","uid":1000,"from":"off","to":"security","result":"ok"}));
    }
    #[test] fn rejects_invalid_and_tampering() {
        let root = root(); let fake = Fake::new();
        assert_eq!(set(root.path(), &fake, "SECURITY").0, core::EXIT_INVALID);
        assert_eq!(dispatch(root.path(), &fake, "autoupdate-reset", serde_json::json!({"extra":true}), 1).0, core::EXIT_INVALID);
        symlink("/tmp/other", root.path().join(DIR).join(LINK)).unwrap();
        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-state", serde_json::json!({}), 1);
        assert_eq!(code, core::EXIT_FAIL); assert_eq!(detail["message"], "tampered configuration");
        assert_eq!(set(root.path(), &fake, "off").0, core::EXIT_FAIL);
        assert_eq!(dispatch(root.path(), &fake, "autoupdate-reset", serde_json::json!({}), 1).0, core::EXIT_OK);
        fs::write(root.path().join(DIR).join(LINK), "tampered").unwrap();
        assert_eq!(dispatch(root.path(), &fake, "autoupdate-reset", serde_json::json!({}), 1).0, core::EXIT_OK);
        let history = fs::read_to_string(root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        assert!(history.contains("\"from\":\"tampered\""));
        assert!(history.contains("\"verb\":\"autoupdate-reset\""));
    }
    #[test] fn failed_systemctl_rolls_back_and_records_failure() {
        let root = root(); let fake = Fake::new();
        assert_eq!(set(root.path(), &fake, "security").0, core::EXIT_OK);
        fake.fail_next.set(true);
        assert_eq!(set(root.path(), &fake, "all").0, core::EXIT_FAIL);
        assert_eq!(mode(&directory(root.path()).unwrap()).unwrap(), Mode::Security); assert!(fake.on.get());
        let history = fs::read_to_string(root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(history.lines().last().unwrap()).unwrap()["result"], "failed");
    }
    #[test] fn refuses_writable_directory_and_reads_status() {
        let root = root(); let fake = Fake::new();
        fs::create_dir_all(root.path().join("run/avalonos-autoupdate")).unwrap();
        fs::write(root.path().join("run/avalonos-autoupdate/status.json"), b"{\"result\":\"ok\"}").unwrap();
        assert_eq!(dispatch(root.path(), &fake, "autoupdate-state", serde_json::json!({}), 1).1["last"]["result"], "ok");
        fs::set_permissions(root.path().join(DIR), fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(set(root.path(), &fake, "security").0, core::EXIT_FAIL);
        assert_eq!(dispatch(root.path(), &fake, "autoupdate-reset", serde_json::json!({}), 1).0, core::EXIT_FAIL);
    }
    #[test] fn batched_settings_state_apply_and_reset_include_docs() {
        struct BatchFake { inner: Fake }
        impl Runner for BatchFake {
            fn run(&self, program: &'static str, args: &[String], input: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
                if program == core::SCAN {
                    return Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] });
                }
                self.inner.run(program, args, input, timeout)
            }
        }
        let root = root();
        fs::create_dir_all(root.path().join("etc/dnf/libdnf5.conf.d")).unwrap();
        let fake = BatchFake { inner: Fake::new() };

        let (code, state) = dispatch(root.path(), &fake, "autoupdate-state", serde_json::json!({}), 1000);
        assert_eq!(code, core::EXIT_OK);
        assert_eq!(state["mode"], "off");
        assert_eq!(state["docs"]["enabled"], false);

        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode": "security", "docs_always": true}), 1000);
        assert_eq!(code, core::EXIT_OK);
        assert_eq!(detail["mode"], "security");
        assert_eq!(detail["docs"]["enabled"], true);

        let (code, state) = dispatch(root.path(), &fake, "autoupdate-state", serde_json::json!({}), 1000);
        assert_eq!(code, core::EXIT_OK);
        assert_eq!(state["mode"], "security");
        assert_eq!(state["docs"]["enabled"], true);

        assert_eq!(dispatch(root.path(), &fake, "autoupdate-reset", serde_json::json!({"docs_always": true}), 1000).0, core::EXIT_INVALID);
        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-reset", serde_json::json!({"docs_always": false}), 1000);
        assert_eq!(code, core::EXIT_OK);
        assert_eq!(detail["mode"], "off");
        assert_eq!(detail["docs"]["enabled"], false);
        assert!(!root.path().join("etc/dnf/libdnf5.conf.d/60-avalonos-docs.conf").exists());

        fs::write(root.path().join("etc/dnf/libdnf5.conf.d/60-avalonos-docs.conf"), b"[main]\ntsflags=other\n").unwrap();
        let (code, state) = dispatch(root.path(), &fake, "autoupdate-state", serde_json::json!({}), 1000);
        assert_eq!(code, core::EXIT_OK);
        assert!(state["docs"]["enabled"].is_null());
        assert_eq!(state["docs"]["error"], "invalid-config");
    }

    struct ScanCtl { inner: Fake, fail: Cell<bool> }
    impl Runner for ScanCtl {
        fn run(&self, program: &'static str, args: &[String], input: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
            if program == core::SCAN {
                let code = if self.fail.get() { 2 } else { 0 };
                return Ok(Output { status: ExitStatus::from_raw(code << 8), stdout: b"finding\n".to_vec(), stderr: b"secret-scan\n".to_vec() });
            }
            self.inner.run(program, args, input, timeout)
        }
    }
    fn docs_dir(root: &Path) { fs::create_dir_all(root.join("etc/dnf/libdnf5.conf.d")).unwrap(); }
    fn docs_file(root: &Path) -> std::path::PathBuf { root.join("etc/dnf/libdnf5.conf.d/60-avalonos-docs.conf") }
    struct ResetDocsHistory;
    impl Drop for ResetDocsHistory { fn drop(&mut self) { FAIL_DOCS_HISTORY.with(|flag| flag.set(false)); } }

    #[test]
    fn batch_stops_when_initial_timer_query_fails() {
        struct QueryFailure { inner: Fake, fail: Cell<bool> }
        impl Runner for QueryFailure {
            fn run(&self, program: &'static str, args: &[String], input: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
                if program == core::SYSTEMCTL && args[0] == "is-enabled" && args[1] == TIMER && self.fail.replace(false) {
                    return Err(CoreError::Invalid("timer query failed"));
                }
                if program == core::SCAN { return Err(CoreError::Invalid("docs scan failed")); }
                self.inner.run(program, args, input, timeout)
            }
        }
        let root = root();
        docs_dir(root.path());
        let fake = QueryFailure { inner: Fake::new(), fail: Cell::new(true) };
        fake.inner.on.set(true);
        symlink(SECURITY, root.path().join(DIR).join(LINK)).unwrap();
        let (code, _) = dispatch(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode":"all", "docs_always":true}), 1000);
        assert_eq!(code, core::EXIT_FAIL);
        assert!(fake.inner.on.get());
        assert_eq!(mode(&directory(root.path()).unwrap()).unwrap(), Mode::Security);
        assert!(!docs_file(root.path()).exists());
    }

    #[test]
    fn docs_scan_failure_after_mode_change_restores_previous_mode() {
        let root = root();
        docs_dir(root.path());
        let fake = ScanCtl { inner: Fake::new(), fail: Cell::new(true) };
        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode": "all", "docs_always": true}), 1000);
        assert_eq!(code, core::EXIT_FAIL);
        assert_eq!(detail["message"], "docs failed; previous mode restored");
        assert_eq!(detail["mode"], "off");
        assert_eq!(detail["mode_result"], "restored");
        assert_eq!(detail["docs"]["enabled"], false);
        assert_eq!(detail["docs_result"], "restored");
        assert_eq!(detail["timer_enabled"], false);
        assert!(!fake.inner.on.get());
        assert_eq!(mode(&directory(root.path()).unwrap()).unwrap(), Mode::Off);
        assert!(!docs_file(root.path()).exists());
        let rendered = detail.to_string();
        assert!(!rendered.contains("finding"));
        assert!(!rendered.contains("secret-scan"));
        let history = fs::read_to_string(root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        let entries: Vec<serde_json::Value> = history.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["result"], "failed");
    }

    #[test]
    fn docs_history_failure_after_mode_change_restores_previous_mode() {
        let _guard = ResetDocsHistory;
        let root = root();
        docs_dir(root.path());
        let fake = ScanCtl { inner: Fake::new(), fail: Cell::new(false) };
        assert_eq!(dispatch(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode": "security"}), 1000).0, core::EXIT_OK);
        assert!(fake.inner.on.get());
        FAIL_DOCS_HISTORY.with(|flag| flag.set(true));
        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode": "all", "docs_always": true}), 1000);
        assert_eq!(code, core::EXIT_FAIL);
        assert_eq!(detail["message"], "history failed; previous state restored");
        assert_eq!(detail["mode"], "security");
        assert_eq!(detail["mode_result"], "restored");
        assert_eq!(detail["docs_result"], "restored");
        assert_eq!(detail["docs"]["enabled"], false);
        assert_eq!(detail["timer_enabled"], true);
        assert!(fake.inner.on.get());
        assert_eq!(mode(&directory(root.path()).unwrap()).unwrap(), Mode::Security);
        assert!(!docs_file(root.path()).exists());
        let history = fs::read_to_string(root.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(history.lines().last().unwrap()).unwrap()["result"], "failed");
    }

    #[test]
    fn docs_scan_failure_on_reset_restores_previous_mode_and_docs() {
        let root = root();
        docs_dir(root.path());
        let fake = ScanCtl { inner: Fake::new(), fail: Cell::new(false) };
        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode": "security", "docs_always": true}), 1000);
        assert_eq!(code, core::EXIT_OK);
        assert_eq!(detail["docs_result"], "ok");
        assert_eq!(fs::read(docs_file(root.path())).unwrap(), DOCS_TEMPLATE);
        fs::set_permissions(docs_file(root.path()), fs::Permissions::from_mode(0o600)).unwrap();
        fake.fail.set(true);
        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-reset", serde_json::json!({"docs_always": false}), 1000);
        assert_eq!(code, core::EXIT_FAIL);
        assert_eq!(detail["message"], "docs failed; previous mode restored");
        assert_eq!(detail["mode"], "security");
        assert_eq!(detail["mode_result"], "restored");
        assert_eq!(detail["docs"]["enabled"], true);
        assert_eq!(detail["docs_result"], "restored");
        assert_eq!(detail["timer_enabled"], true);
        assert!(fake.inner.on.get());
        assert_eq!(mode(&directory(root.path()).unwrap()).unwrap(), Mode::Security);
        assert_eq!(fs::read(docs_file(root.path())).unwrap(), DOCS_TEMPLATE);
        assert_eq!(fs::metadata(docs_file(root.path())).unwrap().mode() & 0o777, 0o600);
        assert!(!detail.to_string().contains("secret-scan"));
    }

    #[test]
    fn batched_set_history_failure_reports_unchanged_parts() {
        let root = root();
        docs_dir(root.path());
        fs::remove_dir_all(root.path().join("var/lib/avalonos")).unwrap();
        fs::write(root.path().join("var/lib/avalonos"), b"blocked").unwrap();
        let fake = ScanCtl { inner: Fake::new(), fail: Cell::new(false) };
        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode": "security", "docs_always": true}), 1);
        assert_eq!(code, core::EXIT_FAIL);
        assert_eq!(detail["message"], "history failed; previous state restored");
        assert_eq!(detail["mode"], "off");
        assert_eq!(detail["mode_result"], "restored");
        assert_eq!(detail["docs_result"], "restored");
        assert_eq!(detail["docs"]["enabled"], false);
        assert!(!fake.inner.on.get());
        assert_eq!(mode(&directory(root.path()).unwrap()).unwrap(), Mode::Off);
        assert!(!docs_file(root.path()).exists());
        assert!(!detail["message"].as_str().unwrap().contains("docs failed"));
    }

    #[test]
    fn batched_reset_of_tampered_link_does_not_restore_it() {
        let root = root();
        docs_dir(root.path());
        symlink("/tmp/other", root.path().join(DIR).join(LINK)).unwrap();
        let fake = ScanCtl { inner: Fake::new(), fail: Cell::new(false) };
        fake.inner.fail_next.set(true);
        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-reset", serde_json::json!({"docs_always": false}), 1);
        assert_eq!(code, core::EXIT_FAIL);
        assert_eq!(detail["message"], "operation failed; rollback failed");
        assert_eq!(detail["mode"], "off");
        assert_eq!(detail["mode_result"], "ok");
        assert_eq!(detail["docs_result"], "unchanged");
        assert!(!root.path().join(DIR).join(LINK).exists());
        assert_eq!(mode(&directory(root.path()).unwrap()).unwrap(), Mode::Off);
    }

    #[test]
    fn post_rollback_timer_query_error_is_null() {
        struct LateTimerQuery { inner: Fake, queries: Cell<u32> }
        impl Runner for LateTimerQuery {
            fn run(&self, program: &'static str, args: &[String], input: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
                if program == core::SCAN {
                    return Ok(Output { status: ExitStatus::from_raw(2 << 8), stdout: b"finding\n".to_vec(), stderr: b"secret-scan\n".to_vec() });
                }
                if program == core::SYSTEMCTL && args.first().is_some_and(|arg| arg == "is-enabled") && args.get(1).is_some_and(|arg| arg == TIMER) {
                    let n = self.queries.get() + 1;
                    self.queries.set(n);
                    // batch_snapshot, change verify, restore verify, then the outcome read.
                    if n == 4 {
                        return Err(CoreError::Invalid("timer query failed"));
                    }
                }
                self.inner.run(program, args, input, timeout)
            }
        }
        let root = root();
        docs_dir(root.path());
        let fake = LateTimerQuery { inner: Fake::new(), queries: Cell::new(0) };
        fake.inner.on.set(true);
        symlink(SECURITY, root.path().join(DIR).join(LINK)).unwrap();
        let (code, detail) = dispatch(root.path(), &fake, "autoupdate-set", serde_json::json!({"mode": "all", "docs_always": true}), 1000);
        assert_eq!(fake.queries.get(), 4, "post-rollback timer read was not the fourth is-enabled");
        assert_eq!(code, core::EXIT_FAIL);
        assert!(detail.get("timer_enabled").is_some_and(serde_json::Value::is_null));
        assert_ne!(detail["timer_enabled"], false);
        assert_eq!(detail["mode"], "security");
        assert_eq!(detail["mode_result"], "restored");
        assert!(fake.inner.on.get(), "rollback kept the snapshotted timer");
        assert_eq!(mode(&directory(root.path()).unwrap()).unwrap(), Mode::Security);
    }

    #[test]
    fn docs_parent_sync_failure_fails_rollback() {
        struct ResetParentSync;
        impl Drop for ResetParentSync {
            fn drop(&mut self) { FAIL_DOCS_PARENT_SYNC.with(|flag| flag.set(false)); }
        }
        let _guard = ResetParentSync;
        let root = root();
        docs_dir(root.path());
        fs::write(docs_file(root.path()), b"leftover\n").unwrap();
        let fake = ScanCtl { inner: Fake::new(), fail: Cell::new(false) };
        FAIL_DOCS_PARENT_SYNC.with(|flag| flag.set(true));
        let mut ctx = FailureContext::new();
        let err = rollback_docs_failure(root.path(), &fake, Some(Mode::Off), false, &None, false, "autoupdate-set", "all", 1000, &mut ctx);
        assert!(err.is_err());
        assert_eq!(ctx.rollback, Rollback::Failed);
        let detail = ctx.outcome.expect("rollback outcome");
        assert_eq!(detail["message"], "docs failed; rollback failed");
        assert_eq!(detail["docs_result"], "failed");
        assert_eq!(detail["mode_result"], "restored");
        assert!(!docs_file(root.path()).exists());
        assert!(!FAIL_DOCS_PARENT_SYNC.with(|flag| flag.get()));
    }
}
