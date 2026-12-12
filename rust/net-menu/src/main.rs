mod ui;

use nix::sys::signal::{kill, sigprocmask, SigSet, SigmaskHow, Signal};
use nix::unistd::Pid;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct PidFile(PathBuf);

impl Drop for PidFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn already_running(path: &Path) -> bool {
    let pid = fs::read_to_string(path)
        .ok()
        .and_then(|value| value.trim().parse::<i32>().ok())
        .filter(|pid| *pid > 0);
    let running = pid.is_some_and(|pid| {
        kill(Pid::from_raw(pid), None).is_ok()
            && kill(Pid::from_raw(pid), Signal::SIGTERM).is_ok()
    });
    let _ = fs::remove_file(path);
    running
}

fn clear_stale(runtime: &Path) {
    if let Ok(entries) = fs::read_dir(runtime) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("avalonos-nm-")
                && entry.path().is_file()
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

fn run() -> Result<(), String> {
    let runtime = env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .ok_or("XDG_RUNTIME_DIR is not set")?;
    let runtime = PathBuf::from(runtime);
    let pid_path = runtime.join("avalonos-net.pid");
    if already_running(&pid_path) {
        return Ok(());
    }
    clear_stale(&runtime);

    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    sigprocmask(SigmaskHow::SIG_BLOCK, Some(&signals), None).map_err(|e| e.to_string())?;
    let stopped = Arc::new(AtomicBool::new(false));
    let flag = stopped.clone();
    std::thread::spawn(move || {
        if signals.wait().is_ok() {
            flag.store(true, Ordering::SeqCst);
        }
    });
    fs::write(&pid_path, std::process::id().to_string()).map_err(|e| e.to_string())?;
    let _pid = PidFile(pid_path);
    ui::run(stopped).map_err(|e| e.to_string())
}

// Internal exec trampoline: spawned children must not inherit the UI's blocked
// SIGTERM/SIGINT mask. CommandExt::exec is a safe API and does not fork here.
fn exec_child() -> Option<i32> {
    let mut args = env::args_os();
    let _ = args.next();
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--avalonos-exec-child")) {
        return None;
    }
    let Some(program) = args.next() else { return Some(1); };
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    if sigprocmask(SigmaskHow::SIG_UNBLOCK, Some(&signals), None).is_err() {
        return Some(1);
    }
    let error = Command::new(program).args(args).exec();
    eprintln!("avalonos-net-menu: could not start helper: {error}");
    Some(1)
}

fn main() {
    if let Some(code) = exec_child() {
        std::process::exit(code);
    }
    if let Err(error) = run() {
        eprintln!("avalonos-net-menu: {error}");
        std::process::exit(1);
    }
}
