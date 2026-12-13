//! Privileged management of the automatic update selection and timer.
#[path = "core.rs"]
pub mod core;

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode { Off, Security, All }
impl Mode {
    fn name(self) -> &'static str { match self { Self::Off => "off", Self::Security => "security", Self::All => "all" } }
    fn target(self) -> Option<&'static str> { match self { Self::Off => None, Self::Security => Some(SECURITY), Self::All => Some(ALL) } }
}
#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct Set { mode: String }

fn directory(root: &Path) -> Result<File, CoreError> {
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(root.join(DIR))?;
    let meta = dir.metadata()?;
    // The test root is owned by the test user; production requires root.
    let owner = if root == Path::new("/") { 0 } else { nix::unistd::geteuid().as_raw() };
    if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o022 != 0 { return Err(CoreError::Invalid("unsafe configuration directory")); }
    Ok(dir)
}
fn mode(dir: &File) -> Result<Mode, CoreError> {
    match readlinkat(dir, LINK) {
        Ok(target) if target == SECURITY => Ok(Mode::Security),
        Ok(target) if target == ALL => Ok(Mode::All),
        Err(Errno::ENOENT) => Ok(Mode::Off),
        Ok(_) | Err(Errno::EINVAL) => Err(CoreError::Invalid("tampered configuration")),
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
fn enabled(runner: &dyn Runner, unit: &'static str) -> Result<bool, CoreError> {
    let out = runner.run(core::SYSTEMCTL, &["is-enabled".into(), unit.into()], None, TIMEOUT)?;
    match (out.status.code(), out.stdout.as_slice()) {
        (Some(0), b"enabled\n") => Ok(true),
        (Some(1), b"disabled\n") => Ok(false),
        (Some(1), b"masked\n") | (Some(4), b"not-found\n") if STOCK_TIMERS.contains(&unit) => Ok(false),
        _ => Err(CoreError::Invalid("cannot determine timer state")),
    }
}
fn timer(runner: &dyn Runner, on: bool) -> Result<(), CoreError> {
    let action = if on { "enable" } else { "disable" };
    let out = runner.run(core::SYSTEMCTL, &[action.into(), "--now".into(), TIMER.into()], None, TIMEOUT)?;
    if out.status.success() { Ok(()) } else { Err(CoreError::Invalid("timer operation failed")) }
}
fn disable_stock(runner: &dyn Runner) -> Result<(), CoreError> {
    for unit in STOCK_TIMERS {
        if enabled(runner, unit)? {
            let out = runner.run(core::SYSTEMCTL, &["disable".into(), "--now".into(), unit.into()], None, TIMEOUT)?;
            if !out.status.success() || enabled(runner, unit)? { return Err(CoreError::Invalid("stock timer operation failed")); }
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
fn change(root: &Path, runner: &dyn Runner, desired: Mode, uid: u32) -> Result<serde_json::Value, CoreError> {
    let dir = directory(root)?;
    let previous = mode(&dir)?;
    let old_timer = enabled(runner, TIMER)?;
    let operation = (|| {
        disable_stock(runner)?;
        replace(&dir, desired)?;
        timer(runner, desired != Mode::Off)?;
        if mode(&dir)? != desired || enabled(runner, TIMER)? != (desired != Mode::Off) { return Err(CoreError::Invalid("verification failed")); }
        Ok(())
    })();
    let result = if operation.is_ok() { "ok" } else { "failed" };
    let rollback = if operation.is_err() {
        let link_result = replace(&dir, previous);
        let timer_result = timer(runner, old_timer);
        let verified = mode(&dir).map(|m| m == previous).unwrap_or(false) && enabled(runner, TIMER).map(|e| e == old_timer).unwrap_or(false);
        link_result.is_ok() && timer_result.is_ok() && verified
    } else { true };
    let history = core::history_append(root, &serde_json::json!({"verb":"autoupdate-set","uid":uid,"from":previous.name(),"to":desired.name(),"result":result}));
    if operation.is_err() { return Err(CoreError::Invalid(if rollback { "operation failed; previous state restored" } else { "operation failed; rollback failed" })); }
    if history.is_err() {
        let link_result = replace(&dir, previous);
        let timer_result = timer(runner, old_timer);
        let verified = mode(&dir).map(|m| m == previous).unwrap_or(false) && enabled(runner, TIMER).map(|e| e == old_timer).unwrap_or(false);
        return Err(CoreError::Invalid(if link_result.is_ok() && timer_result.is_ok() && verified { "history failed; previous state restored" } else { "history failed; rollback failed" }));
    }
    Ok(serde_json::json!({"mode":desired.name()}))
}
fn reset(root: &Path, runner: &dyn Runner, uid: u32) -> Result<serde_json::Value, CoreError> {
    let dir = directory(root)?;
    let previous = match mode(&dir) {
        Ok(m) => m.name(),
        Err(CoreError::Invalid("tampered configuration")) => "tampered",
        Err(e) => return Err(e),
    };
    let operation = (|| -> Result<(), CoreError> {
        replace(&dir, Mode::Off)?;
        timer(runner, false)?;
        disable_stock(runner)?;
        if mode(&dir)? != Mode::Off || enabled(runner, TIMER)? || enabled(runner, STOCK)? || enabled(runner, STOCK_COMPAT)? { return Err(CoreError::Invalid("verification failed")); }
        Ok(())
    })();
    let result = if operation.is_ok() { "ok" } else { "failed" };
    core::history_append(root, &serde_json::json!({"verb":"autoupdate-reset", "uid":uid, "from":previous, "to":"off", "result":result}))?;
    operation?;
    Ok(serde_json::json!({"mode":"off"}))
}
fn perform(root: &Path, runner: &dyn Runner, verb: &str, request: serde_json::Value, uid: u32) -> Result<serde_json::Value, CoreError> {
    match verb {
        "autoupdate-state" => {
            let _: Empty = serde_json::from_value(request)?;
            let current = mode(&directory(root)?)?;
            Ok(serde_json::json!({"mode":current.name(), "timer_enabled":enabled(runner, TIMER)?, "stock_timer_enabled":enabled(runner, STOCK)? | enabled(runner, STOCK_COMPAT)?, "last":last(root)?}))
        },
        "autoupdate-set" => {
            let req: Set = serde_json::from_value(request)?;
            let desired = match req.mode.as_str() { "off" => Mode::Off, "security" => Mode::Security, "all" => Mode::All, _ => return Err(CoreError::Invalid("invalid mode")) };
            change(root, runner, desired, uid)
        },
        "autoupdate-reset" => { let _: Empty = serde_json::from_value(request)?; reset(root, runner, uid) },
        _ => Err(CoreError::Invalid("invalid verb")),
    }
}
pub fn dispatch(root: &Path, runner: &dyn Runner, verb: &str, request: serde_json::Value, uid: u32) -> (i32, serde_json::Value) {
    match perform(root, runner, verb, request, uid) {
        Ok(detail) => (core::EXIT_OK, detail),
        Err(CoreError::Json(_) | CoreError::Invalid("invalid mode") | CoreError::Invalid("invalid verb")) => (core::EXIT_INVALID, serde_json::json!({"message":"Invalid request"})),
        Err(CoreError::HistoryFailed) => (core::EXIT_FAIL, serde_json::json!({"code":"history-failed","message":"Operation completed but history could not be saved"})),
        Err(CoreError::Invalid(message)) => (core::EXIT_FAIL, serde_json::json!({"message":message})),
        Err(_) => (core::EXIT_FAIL, serde_json::json!({"message":"Operation failed"})),
    }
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
}
