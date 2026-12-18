//! Shared primitives for privileged Software Center wrappers.
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{mpsc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use nix::sys::signal::{kill, killpg, Signal};
use nix::sys::stat::{umask, Mode};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{getgrouplist, Group, Pid, Uid, User};
use serde::de::DeserializeOwned;

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAIL: i32 = 1;
pub const EXIT_INVALID: i32 = 2;
pub const EXIT_DRIFT: i32 = 75;
pub const DNF5: &str = "/usr/bin/dnf5";
pub const RPM: &str = "/usr/bin/rpm";
pub const RPMKEYS: &str = "/usr/bin/rpmkeys";
pub const GPG: &str = "/usr/bin/gpg";
pub const FLATPAK: &str = "/usr/bin/flatpak";
pub const CURL: &str = "/usr/bin/curl";
pub const SETPRIV: &str = "/usr/bin/setpriv";
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
pub const BOOT_BASELINE: &str = "/usr/libexec/avalonos/boot-baseline";
pub const SCAN: &str = "/usr/libexec/avalonos/dnf-config-scan";
const STREAM_CAP: usize = 8 * 1024 * 1024;
const HISTORY_CAP: usize = 64 * 1024;
const HISTORY_ROTATE_BYTES: u64 = 4 * 1024 * 1024;
const QUIESCE_TIMEOUT: Duration = Duration::from_secs(10);
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const QUIESCE_POLL: Duration = Duration::from_millis(10);
const PROC_STAT_CAP: usize = 8192;
const CGROUP_FILE_CAP: usize = 1024 * 1024;
const CGROUP_DIR_LIMIT: usize = 256;
const REAP_ITER_LIMIT: usize = 1024;

static SUBPROCESS_GATE: Mutex<()> = Mutex::new(());

pub(crate) fn lock_subprocess_gate() -> MutexGuard<'static, ()> {
    match SUBPROCESS_GATE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(target_os = "linux")]
fn ensure_child_subreaper() -> Result<(), CoreError> {
    nix::sys::prctl::set_child_subreaper(true).map_err(|_| CoreError::QuiescenceFailed)
}

#[cfg(not(target_os = "linux"))]
fn ensure_child_subreaper() -> Result<(), CoreError> {
    Ok(())
}

#[derive(Debug)]
pub enum CoreError {
    Io(io::Error), Invalid(&'static str), Unauthorized, Timeout, OutputLimit,
    QuiescenceFailed,
    ScanFailed(String), ScanError, HistoryFailed, Json(serde_json::Error),
    Untrusted(String),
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
    // Helper keeps umask 077 for sc.lock, history.jsonl, temp files and non-dnf5
    // children; SystemRunner temporarily sets 027 only while spawning dnf5.
    let _ = umask(Mode::S_IRWXG | Mode::S_IRWXO);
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
pub fn sanitize_line(line: &str) -> String {
    line.chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c as u32,
                    0x061c | 0x200e..=0x200f | 0x2028..=0x202e | 0x2066..=0x206f
                )
            {
                '?'
            } else {
                c
            }
        })
        .collect()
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcInfo {
    pid: i32,
    ppid: i32,
    pgid: i32,
    sid: i32,
    state: char,
    starttime: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcIdentity {
    pid: i32,
    starttime: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcLookup {
    Found(ProcInfo),
    NotFound,
    Unreadable,
}

fn read_small_bytes(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let limit = u64::try_from(cap)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| io::Error::other("read limit overflow"))?;
    let mut bytes = Vec::new();
    f.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > cap {
        return Err(io::Error::other("file exceeds read cap"));
    }
    Ok(bytes)
}

fn parse_proc_stat(expected_pid: i32, stat: &[u8]) -> Option<ProcInfo> {
    if expected_pid <= 0 {
        return None;
    }
    let lparen = stat.iter().position(|&b| b == b'(')?;
    let rparen = stat.iter().rposition(|&b| b == b')')?;
    if lparen >= rparen {
        return None;
    }
    let pid_str = std::str::from_utf8(&stat[..lparen]).ok()?.trim();
    let pid = pid_str.parse::<i32>().ok()?;
    if pid != expected_pid {
        return None;
    }
    let rest = std::str::from_utf8(&stat[rparen + 1..]).ok()?;
    let mut fields = rest.split_ascii_whitespace();
    let state_field = fields.next()?; // field 3: state
    if state_field.len() != 1 {
        return None;
    }
    let state = state_field.chars().next()?;
    let ppid = fields.next()?.parse::<i32>().ok()?; // field 4: ppid
    let pgid = fields.next()?.parse::<i32>().ok()?; // field 5: pgrp
    let sid = fields.next()?.parse::<i32>().ok()?; // field 6: session
    // Fields 7..=21 are 15 tokens; nth(15) yields field 22 (starttime).
    let starttime = fields.nth(15)?.parse::<u64>().ok()?;
    Some(ProcInfo { pid, ppid, pgid, sid, state, starttime })
}

fn lookup_proc_info(proc_root: &Path, pid: i32) -> ProcLookup {
    if pid <= 0 {
        return ProcLookup::NotFound;
    }
    let stat_path = proc_root.join(pid.to_string()).join("stat");
    match read_small_bytes(&stat_path, PROC_STAT_CAP) {
        Ok(bytes) => match parse_proc_stat(pid, &bytes) {
            Some(info) => ProcLookup::Found(info),
            None => ProcLookup::Unreadable,
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => {
            ProcLookup::NotFound
        }
        Err(_) => ProcLookup::Unreadable,
    }
}

fn read_proc_table_bounded(
    proc_root: &Path,
    required_pid: i32,
    mut is_expired: impl FnMut() -> bool,
) -> Result<BTreeMap<i32, ProcInfo>, CoreError> {
    if is_expired() {
        return Err(CoreError::QuiescenceFailed);
    }
    let entries = fs::read_dir(proc_root).map_err(|_| CoreError::QuiescenceFailed)?;
    let mut table = BTreeMap::new();
    for entry in entries {
        if is_expired() {
            return Err(CoreError::QuiescenceFailed);
        }
        let Ok(entry) = entry else { continue };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else { continue };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name.parse::<i32>() else { continue };
        if pid <= 0 {
            continue;
        }
        let stat_path = proc_root.join(name).join("stat");
        let bytes = match read_small_bytes(&stat_path, PROC_STAT_CAP) {
            Ok(b) => b,
            Err(_) => {
                if pid == required_pid {
                    return Err(CoreError::QuiescenceFailed);
                }
                continue;
            }
        };
        if let Some(info) = parse_proc_stat(pid, &bytes) {
            table.insert(pid, info);
        } else if pid == required_pid {
            return Err(CoreError::QuiescenceFailed);
        }
    }
    if is_expired() {
        return Err(CoreError::QuiescenceFailed);
    }
    if !table.contains_key(&required_pid) {
        return Err(CoreError::QuiescenceFailed);
    }
    Ok(table)
}

fn collect_descendants(table: &BTreeMap<i32, ProcInfo>, root_pid: i32) -> Vec<ProcInfo> {
    let mut children_by_ppid: BTreeMap<i32, Vec<ProcInfo>> = BTreeMap::new();
    for info in table.values() {
        if info.pid != info.ppid {
            children_by_ppid.entry(info.ppid).or_default().push(*info);
        }
    }
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    let mut descendants = Vec::new();
    queue.push_back(root_pid);
    visited.insert(root_pid);
    while let Some(parent) = queue.pop_front() {
        if let Some(children) = children_by_ppid.get(&parent) {
            for &child in children {
                if visited.insert(child.pid) {
                    descendants.push(child);
                    queue.push_back(child.pid);
                }
            }
        }
    }
    descendants
}

fn parse_cgroup_v2_rel_path(cgroup_text: &str) -> Option<PathBuf> {
    for line in cgroup_text.lines() {
        let Some(raw) = line.strip_prefix("0::") else { continue };
        if !raw.starts_with('/') || raw == "/" || raw.contains('\0') {
            return None;
        }
        let rel = Path::new(raw.trim_start_matches('/'));
        if rel.as_os_str().is_empty()
            || !rel.components().all(|c| matches!(c, Component::Normal(_)))
        {
            return None;
        }
        return Some(rel.to_path_buf());
    }
    None
}

fn parse_cgroup_procs(text: &str) -> Result<BTreeSet<i32>, CoreError> {
    let mut pids = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CoreError::QuiescenceFailed);
        }
        let pid = trimmed.parse::<i32>().map_err(|_| CoreError::QuiescenceFailed)?;
        if pid <= 0 {
            return Err(CoreError::QuiescenceFailed);
        }
        pids.insert(pid);
    }
    Ok(pids)
}

fn read_cgroup_tree_pids_bounded(
    cg_dir: &Path,
    mut is_expired: impl FnMut() -> bool,
) -> Result<BTreeSet<i32>, CoreError> {
    if is_expired() {
        return Err(CoreError::QuiescenceFailed);
    }
    let mut pids = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(cg_dir.to_path_buf());
    let mut visited_dirs = 0usize;
    while let Some(dir) = queue.pop_front() {
        if is_expired() {
            return Err(CoreError::QuiescenceFailed);
        }
        visited_dirs += 1;
        if visited_dirs > CGROUP_DIR_LIMIT {
            return Err(CoreError::QuiescenceFailed);
        }
        let procs_path = dir.join("cgroup.procs");
        let bytes = match read_small_bytes(&procs_path, CGROUP_FILE_CAP) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound && dir.as_path() != cg_dir => continue,
            Err(_) => return Err(CoreError::QuiescenceFailed),
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| CoreError::QuiescenceFailed)?;
        pids.extend(parse_cgroup_procs(text)?);
        if is_expired() {
            return Err(CoreError::QuiescenceFailed);
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound && dir.as_path() != cg_dir => continue,
            Err(_) => return Err(CoreError::QuiescenceFailed),
        };
        for entry in entries {
            if is_expired() {
                return Err(CoreError::QuiescenceFailed);
            }
            let Ok(entry) = entry else { continue };
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                queue.push_back(entry.path());
            }
        }
    }
    if is_expired() {
        return Err(CoreError::QuiescenceFailed);
    }
    Ok(pids)
}

fn read_cgroup_tree_pids(cg_dir: &Path) -> Result<BTreeSet<i32>, CoreError> {
    read_cgroup_tree_pids_bounded(cg_dir, || false)
}

fn detect_dedicated_cgroup_dir_in(
    cgroup_file: &Path,
    cgroup_mount: &Path,
    self_pid: i32,
) -> Option<PathBuf> {
    let bytes = read_small_bytes(cgroup_file, CGROUP_FILE_CAP).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let rel = parse_cgroup_v2_rel_path(text)?;
    let cg_dir = cgroup_mount.join(rel);
    let pids = read_cgroup_tree_pids(&cg_dir).ok()?;
    if pids.len() == 1 && pids.contains(&self_pid) {
        Some(cg_dir)
    } else {
        None
    }
}

fn detect_dedicated_cgroup_dir(self_pid: i32) -> Option<PathBuf> {
    detect_dedicated_cgroup_dir_in(
        Path::new("/proc/self/cgroup"),
        Path::new("/sys/fs/cgroup"),
        self_pid,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DescendantEntry {
    pid: i32,
    /// Known process group ID from `/proc/<pid>/stat`; `None` if unknown or
    /// unreadable (treated conservatively as escaped).
    pgid: Option<i32>,
    /// Start time (field 22 of `/proc/<pid>/stat`) captured at discovery for
    /// PID-reuse re-validation before signaling; `None` if unreadable.
    starttime: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReapStatus {
    /// `waitpid(-1, WNOHANG | __WALL)` returned `ECHILD`: kernel confirms zero
    /// direct children (normal or clone, live or unreaped zombies).
    NoChildren,
    /// At least one direct child remains (`StillAlive`) or the per-pass reap
    /// cap was reached while children were still exiting.
    ChildrenRemain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillOutcome {
    Signaled,
    Skipped,
}

trait QuiesceOps {
    fn elapsed(&mut self) -> Duration;
    fn sleep(&mut self, dur: Duration);
    fn kill_pgid(
        &mut self,
        pgid: i32,
        witness: ProcIdentity,
        self_pid: i32,
    ) -> Result<KillOutcome, CoreError>;
    fn kill_pid(
        &mut self,
        target: ProcIdentity,
        self_pid: i32,
    ) -> Result<KillOutcome, CoreError>;
    fn kill_direct_child(&mut self);
    fn try_reap_direct_child(&mut self) -> Result<bool, CoreError>;
    fn scan_descendants(
        &mut self,
        self_pid: i32,
        timeout: Duration,
    ) -> Result<Vec<DescendantEntry>, CoreError>;
    fn reap_any_children(&mut self, timeout: Duration) -> Result<ReapStatus, CoreError>;
}

fn reap_wait_flags() -> WaitPidFlag {
    #[cfg(target_os = "linux")]
    {
        WaitPidFlag::WNOHANG | WaitPidFlag::__WALL
    }
    #[cfg(not(target_os = "linux"))]
    {
        WaitPidFlag::WNOHANG
    }
}

fn reap_children_nonblocking_with(
    mut wait_fn: impl FnMut(Pid, WaitPidFlag) -> Result<WaitStatus, Errno>,
    mut is_expired: impl FnMut() -> bool,
) -> Result<ReapStatus, CoreError> {
    let flags = reap_wait_flags();
    for _ in 0..REAP_ITER_LIMIT {
        if is_expired() {
            return Err(CoreError::QuiescenceFailed);
        }
        match wait_fn(Pid::from_raw(-1), flags) {
            Err(Errno::ECHILD) => {
                if is_expired() {
                    return Err(CoreError::QuiescenceFailed);
                }
                return Ok(ReapStatus::NoChildren);
            }
            Ok(WaitStatus::StillAlive) => return Ok(ReapStatus::ChildrenRemain),
            Ok(_) | Err(Errno::EINTR) => continue,
            Err(_) => return Err(CoreError::QuiescenceFailed),
        }
    }
    if is_expired() {
        return Err(CoreError::QuiescenceFailed);
    }
    Ok(ReapStatus::ChildrenRemain)
}

fn reap_children_nonblocking(is_expired: impl FnMut() -> bool) -> Result<ReapStatus, CoreError> {
    reap_children_nonblocking_with(|pid, flags| waitpid(pid, Some(flags)), is_expired)
}

fn validate_and_kill_pid_with(
    target: ProcIdentity,
    self_pid: i32,
    mut lookup: impl FnMut(i32) -> ProcLookup,
    mut signal_pid: impl FnMut(Pid, Signal) -> Result<(), Errno>,
) -> Result<KillOutcome, CoreError> {
    if target.pid <= 1 || target.pid == self_pid {
        return Err(CoreError::QuiescenceFailed);
    }
    let current = match lookup(target.pid) {
        ProcLookup::Found(info) => info,
        // Vanished or unreadable `/proc/<pid>/stat`: skip rather than risk
        // signaling an unverified or recycled PID.
        ProcLookup::NotFound | ProcLookup::Unreadable => return Ok(KillOutcome::Skipped),
    };
    if current.pid != target.pid || current.starttime != target.starttime {
        return Ok(KillOutcome::Skipped);
    }
    match signal_pid(Pid::from_raw(target.pid), Signal::SIGKILL) {
        Ok(()) => Ok(KillOutcome::Signaled),
        Err(Errno::ESRCH) => Ok(KillOutcome::Skipped),
        Err(_) => Err(CoreError::QuiescenceFailed),
    }
}

fn validate_and_kill_pgid_with(
    pgid: i32,
    witness: ProcIdentity,
    self_pid: i32,
    mut lookup: impl FnMut(i32) -> ProcLookup,
    mut signal_pgid: impl FnMut(Pid, Signal) -> Result<(), Errno>,
) -> Result<KillOutcome, CoreError> {
    if pgid <= 1 || pgid == self_pid || witness.pid <= 1 || witness.pid == self_pid {
        return Err(CoreError::QuiescenceFailed);
    }
    let current = match lookup(witness.pid) {
        ProcLookup::Found(info) => info,
        ProcLookup::NotFound | ProcLookup::Unreadable => return Ok(KillOutcome::Skipped),
    };
    if current.pid != witness.pid
        || current.starttime != witness.starttime
        || current.pgid != pgid
    {
        return Ok(KillOutcome::Skipped);
    }
    match signal_pgid(Pid::from_raw(pgid), Signal::SIGKILL) {
        Ok(()) => Ok(KillOutcome::Signaled),
        Err(Errno::ESRCH) => Ok(KillOutcome::Skipped),
        Err(_) => Err(CoreError::QuiescenceFailed),
    }
}

fn kill_target_pid(target: ProcIdentity, self_pid: i32) -> Result<KillOutcome, CoreError> {
    validate_and_kill_pid_with(
        target,
        self_pid,
        |pid| lookup_proc_info(Path::new("/proc"), pid),
        |pid, sig| kill(pid, sig),
    )
}

fn kill_target_pgid(
    pgid: i32,
    witness: ProcIdentity,
    self_pid: i32,
) -> Result<KillOutcome, CoreError> {
    validate_and_kill_pgid_with(
        pgid,
        witness,
        self_pid,
        |pid| lookup_proc_info(Path::new("/proc"), pid),
        |pgrp, sig| killpg(pgrp, sig),
    )
}

fn scan_descendants_in(
    proc_root: &Path,
    self_pid: i32,
    dedicated_cgroup: Option<&Path>,
    mut is_expired: impl FnMut() -> bool,
) -> Result<Vec<DescendantEntry>, CoreError> {
    if is_expired() {
        return Err(CoreError::QuiescenceFailed);
    }
    let proc_table = read_proc_table_bounded(proc_root, self_pid, &mut is_expired)?;
    let mut found: BTreeMap<i32, (Option<i32>, Option<u64>)> = BTreeMap::new();
    for desc in collect_descendants(&proc_table, self_pid) {
        if is_expired() {
            return Err(CoreError::QuiescenceFailed);
        }
        found.insert(desc.pid, (Some(desc.pgid), Some(desc.starttime)));
    }
    // Best-effort cgroup.procs scan when a dedicated cgroup is readable;
    // tolerate vanished/unreadable entries rather than requiring a dedicated cgroup,
    // while still failing closed if the deadline expires mid-walk.
    if let Some(cg_dir) = dedicated_cgroup {
        if is_expired() {
            return Err(CoreError::QuiescenceFailed);
        }
        match read_cgroup_tree_pids_bounded(cg_dir, &mut is_expired) {
            Ok(cg_pids) => {
                for pid in cg_pids {
                    if is_expired() {
                        return Err(CoreError::QuiescenceFailed);
                    }
                    if pid == self_pid || found.contains_key(&pid) {
                        continue;
                    }
                    let (pgid, starttime) = if let Some(info) = proc_table.get(&pid) {
                        (Some(info.pgid), Some(info.starttime))
                    } else {
                        match lookup_proc_info(proc_root, pid) {
                            ProcLookup::Found(info) => (Some(info.pgid), Some(info.starttime)),
                            ProcLookup::NotFound => continue,
                            ProcLookup::Unreadable => (None, None),
                        }
                    };
                    found.insert(pid, (pgid, starttime));
                }
            }
            Err(_) => {
                if is_expired() {
                    return Err(CoreError::QuiescenceFailed);
                }
            }
        }
    }
    if is_expired() {
        return Err(CoreError::QuiescenceFailed);
    }
    Ok(found
        .into_iter()
        .map(|(pid, (pgid, starttime))| DescendantEntry { pid, pgid, starttime })
        .collect())
}

struct RealQuiesceOps<'a> {
    child: &'a mut Child,
    dedicated_cgroup: Option<&'a Path>,
    start: Instant,
}

impl<'a> RealQuiesceOps<'a> {
    fn new(child: &'a mut Child, dedicated_cgroup: Option<&'a Path>) -> Self {
        Self { child, dedicated_cgroup, start: Instant::now() }
    }
}

impl QuiesceOps for RealQuiesceOps<'_> {
    fn elapsed(&mut self) -> Duration {
        self.start.elapsed()
    }
    fn sleep(&mut self, dur: Duration) {
        std::thread::sleep(dur);
    }
    fn kill_pgid(
        &mut self,
        pgid: i32,
        witness: ProcIdentity,
        self_pid: i32,
    ) -> Result<KillOutcome, CoreError> {
        kill_target_pgid(pgid, witness, self_pid)
    }
    fn kill_pid(
        &mut self,
        target: ProcIdentity,
        self_pid: i32,
    ) -> Result<KillOutcome, CoreError> {
        kill_target_pid(target, self_pid)
    }
    fn kill_direct_child(&mut self) {
        let _ = self.child.kill();
    }
    fn try_reap_direct_child(&mut self) -> Result<bool, CoreError> {
        match self.child.try_wait() {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(_) => Err(CoreError::QuiescenceFailed),
        }
    }
    fn scan_descendants(
        &mut self,
        self_pid: i32,
        timeout: Duration,
    ) -> Result<Vec<DescendantEntry>, CoreError> {
        let start = self.start;
        scan_descendants_in(
            Path::new("/proc"),
            self_pid,
            self.dedicated_cgroup,
            || start.elapsed() >= timeout,
        )
    }
    fn reap_any_children(&mut self, timeout: Duration) -> Result<ReapStatus, CoreError> {
        let start = self.start;
        reap_children_nonblocking(|| start.elapsed() >= timeout)
    }
}

/// Subreaper-backed quiescence loop with `__WALL` reaping, `(pid, starttime)`
/// re-validation before every signal, and strict deadline enforcement.
///
/// Because the runner calls `PR_SET_CHILD_SUBREAPER` before spawning, orphans
/// are reparented to the runner and `waitpid(-1, WNOHANG | __WALL)` waits for
/// both normal children and exit-signal-0 / `CLONE_PARENT` clone children.
/// `/proc` and optional cgroup scans serve as best-effort discovery sources;
/// every discovered target is re-validated via `(pid, starttime)` immediately
/// before `SIGKILL`, and `killpg` is never sent unless a leader/member witness
/// in that group was just re-validated.
///
/// Quiescence is declared only when `child_reaped` is true,
/// `waitpid(-1, WNOHANG | __WALL)` returns `ECHILD`, a final descendant scan
/// returns empty, AND elapsed time is still strictly below `timeout`. Fails
/// closed with `CoreError::QuiescenceFailed` if the deadline expires (including
/// mid-scan or before accepting a clean result) or if any descendant escaped
/// the managed process group.
fn quiesce_with_ops(
    pgid_raw: u32,
    self_pid: i32,
    mut child_reaped: bool,
    child_starttime: Option<u64>,
    timeout: Duration,
    ops: &mut impl QuiesceOps,
) -> Result<(), CoreError> {
    let pgid_i32 = i32::try_from(pgid_raw).map_err(|_| CoreError::QuiescenceFailed)?;
    if pgid_i32 <= 1 || self_pid <= 1 || pgid_i32 == self_pid {
        return Err(CoreError::QuiescenceFailed);
    }

    let mut escaped_detected = false;

    loop {
        if ops.elapsed() >= timeout {
            return Err(CoreError::QuiescenceFailed);
        }

        if !child_reaped {
            ops.kill_direct_child();
        }

        let scanned = ops.scan_descendants(self_pid, timeout)?;
        let mut pgid_witness: Option<ProcIdentity> = if !child_reaped {
            child_starttime.map(|starttime| ProcIdentity { pid: pgid_i32, starttime })
        } else {
            None
        };

        // Prefer killing individually discovered descendants after re-validating
        // (pid, starttime) immediately before each SIGKILL.
        for desc in &scanned {
            if ops.elapsed() >= timeout {
                return Err(CoreError::QuiescenceFailed);
            }
            if !child_reaped && desc.pid == pgid_i32 {
                if pgid_witness.is_none() && desc.pgid == Some(pgid_i32) {
                    if let Some(starttime) = desc.starttime {
                        pgid_witness = Some(ProcIdentity { pid: desc.pid, starttime });
                    }
                }
                continue;
            }
            if desc.pgid != Some(pgid_i32) {
                escaped_detected = true;
            } else if pgid_witness.is_none() {
                if let Some(starttime) = desc.starttime {
                    pgid_witness = Some(ProcIdentity { pid: desc.pid, starttime });
                }
            }
            if let Some(starttime) = desc.starttime {
                ops.kill_pid(ProcIdentity { pid: desc.pid, starttime }, self_pid)?;
            }
        }

        // Never killpg unless a leader/member identity in pgid_i32 is re-validated
        // immediately before signaling.
        if let Some(witness) = pgid_witness {
            if ops.elapsed() >= timeout {
                return Err(CoreError::QuiescenceFailed);
            }
            if let Err(e) = ops.kill_pgid(pgid_i32, witness, self_pid) {
                if !child_reaped {
                    ops.kill_direct_child();
                    let _ = ops.try_reap_direct_child();
                }
                return Err(e);
            }
        }

        if !child_reaped && ops.try_reap_direct_child()? {
            child_reaped = true;
        }

        if child_reaped {
            let reap_status = ops.reap_any_children(timeout)?;
            if reap_status == ReapStatus::NoChildren {
                let final_scan = ops.scan_descendants(self_pid, timeout)?;
                if final_scan.is_empty() {
                    if ops.elapsed() >= timeout {
                        return Err(CoreError::QuiescenceFailed);
                    }
                    break;
                }
                for desc in &final_scan {
                    if ops.elapsed() >= timeout {
                        return Err(CoreError::QuiescenceFailed);
                    }
                    if desc.pgid != Some(pgid_i32) {
                        escaped_detected = true;
                    }
                    if let Some(starttime) = desc.starttime {
                        ops.kill_pid(ProcIdentity { pid: desc.pid, starttime }, self_pid)?;
                    }
                }
            }
        }

        let elapsed = ops.elapsed();
        if elapsed >= timeout {
            return Err(CoreError::QuiescenceFailed);
        }
        ops.sleep(QUIESCE_POLL.min(timeout.saturating_sub(elapsed)));
    }

    if ops.elapsed() >= timeout {
        return Err(CoreError::QuiescenceFailed);
    }
    if escaped_detected {
        return Err(CoreError::QuiescenceFailed);
    }
    Ok(())
}

/// Terminate every descendant of this runner (preferring individually discovered
/// PIDs re-validated via `(pid, starttime)` before each `SIGKILL`, plus
/// identity-validated `killpg` while a member witness exists, with `/proc` and
/// optional `cgroup.procs` as best-effort discovery sources) and wait (bounded
/// by `timeout`) until `waitpid(-1, WNOHANG | __WALL)` returns `ECHILD` and a
/// final scan is empty before the deadline expires. Fails closed if any
/// descendant escaped the managed process group or if the deadline expires.
fn quiesce_process_group(
    pgid_raw: u32,
    child: &mut Child,
    child_reaped: bool,
    child_starttime: Option<u64>,
    timeout: Duration,
    dedicated_cgroup: Option<&Path>,
) -> Result<(), CoreError> {
    let self_pid = i32::try_from(std::process::id()).map_err(|_| CoreError::QuiescenceFailed)?;
    let mut ops = RealQuiesceOps::new(child, dedicated_cgroup);
    quiesce_with_ops(pgid_raw, self_pid, child_reaped, child_starttime, timeout, &mut ops)
}

static SPAWN_UMASK_LOCK: Mutex<()> = Mutex::new(());

struct UmaskGuard(Mode);
impl UmaskGuard {
    fn set(mode: Mode) -> Self { Self(umask(mode)) }
}
impl Drop for UmaskGuard {
    fn drop(&mut self) { let _ = umask(self.0); }
}

fn child_umask(prog: &str) -> Option<Mode> {
    // CIS umask 027: group-write plus every other-class bit.
    (prog == DNF5).then_some(Mode::S_IWGRP | Mode::S_IRWXO)
}

fn spawn_with_umask(prog: &str, command: &mut Command) -> io::Result<Child> {
    let _lock = SPAWN_UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = child_umask(prog).map(UmaskGuard::set);
    command.spawn()
}

fn run_command_bounded(
    prog: &OsStr,
    args: &[String],
    stdin: Option<&[u8]>,
    timeout: Duration,
    quiesce_timeout: Duration,
    pipe_drain_timeout: Duration,
) -> Result<Output, CoreError> {
    let _gate = lock_subprocess_gate();
    ensure_child_subreaper()?;
    // Precondition: the runner has no other live children before spawning a
    // transaction so ECHILD from waitpid(-1, WNOHANG | __WALL) is authoritative.
    if reap_children_nonblocking(|| false)? != ReapStatus::NoChildren {
        return Err(CoreError::QuiescenceFailed);
    }
    let self_pid = i32::try_from(std::process::id()).map_err(|_| CoreError::QuiescenceFailed)?;
    let dedicated_cgroup = detect_dedicated_cgroup_dir(self_pid);
    let prog_name = prog.to_str().ok_or(CoreError::Invalid("program not allowed"))?;
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .env("LC_ALL", "C.UTF-8")
        .process_group(0)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn_with_umask(prog_name, &mut cmd)?;
    let pgid = child.id();
    let child_starttime = i32::try_from(pgid).ok().and_then(|pid| {
        match lookup_proc_info(Path::new("/proc"), pid) {
            ProcLookup::Found(info) => Some(info.starttime),
            ProcLookup::NotFound | ProcLookup::Unreadable => None,
        }
    });
    let (tx, rx) = mpsc::channel();
    let streams: [Option<Box<dyn Read + Send>>; 2] = [
        child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
        child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
    ];
    for (index, stream) in streams.into_iter().enumerate() {
        let Some(stream) = stream else {
            quiesce_process_group(pgid, &mut child, false, child_starttime, quiesce_timeout, dedicated_cgroup.as_deref())?;
            return Err(CoreError::Invalid("missing output pipe"));
        };
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut data = Vec::new();
            let r = stream.take((STREAM_CAP + 1) as u64).read_to_end(&mut data);
            let _ = tx.send((index, r.map(|_| data)));
        });
    }
    if let Some(input) = stdin {
        let Some(mut pipe) = child.stdin.take() else {
            quiesce_process_group(pgid, &mut child, false, child_starttime, quiesce_timeout, dedicated_cgroup.as_deref())?;
            return Err(CoreError::Invalid("missing input pipe"));
        };
        let input = input.to_vec();
        let tx = tx.clone();
        std::thread::spawn(move || {
            let r = pipe.write_all(&input).map(|_| Vec::new());
            let _ = tx.send((2, r));
        });
    }
    drop(tx);
    let start = Instant::now();
    let mut out = None;
    let mut err = None;
    let mut input_done = stdin.is_none();
    let mut status = None;
    let mut quiesced_at: Option<Instant> = None;
    let mut quiesce_failed = false;
    let outcome = loop {
        while let Ok((i, r)) = rx.try_recv() {
            match r {
                Err(e) => { out = Some(Err(CoreError::Io(e))); break; }
                Ok(data) if data.len() > STREAM_CAP => { out = Some(Err(CoreError::OutputLimit)); break; }
                Ok(data) => match i { 0 => out = Some(Ok(data)), 1 => err = Some(data), _ => input_done = true },
            }
        }
        if matches!(out, Some(Err(_))) {
            break Err(out.take().and_then(Result::err).unwrap_or(CoreError::OutputLimit));
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(s)) => {
                    status = Some(s);
                    match quiesce_process_group(pgid, &mut child, true, None, quiesce_timeout, dedicated_cgroup.as_deref()) {
                        Ok(()) => {
                            quiesced_at = Some(Instant::now());
                            continue;
                        }
                        Err(e) => {
                            quiesce_failed = true;
                            break Err(e);
                        }
                    }
                }
                Ok(None) => (),
                Err(e) => break Err(e.into()),
            }
        }
        if status.is_some() && out.is_some() && err.is_some() && input_done {
            break Ok(Output {
                status: status.take().ok_or(CoreError::Invalid("missing status"))?,
                stdout: out.take().ok_or(CoreError::Invalid("missing stdout"))??,
                stderr: err.take().ok_or(CoreError::Invalid("missing stderr"))?,
            });
        }
        if let Some(q_at) = quiesced_at {
            if q_at.elapsed() >= pipe_drain_timeout {
                break Err(CoreError::QuiescenceFailed);
            }
            std::thread::sleep(QUIESCE_POLL.min(pipe_drain_timeout.saturating_sub(q_at.elapsed())));
        } else {
            if start.elapsed() >= timeout {
                break Err(CoreError::Timeout);
            }
            std::thread::sleep(QUIESCE_POLL.min(timeout.saturating_sub(start.elapsed())));
        }
    };
    if quiesced_at.is_none() && !quiesce_failed {
        let live_starttime = if status.is_some() { None } else { child_starttime };
        quiesce_process_group(pgid, &mut child, status.is_some(), live_starttime, quiesce_timeout, dedicated_cgroup.as_deref())?;
    }
    outcome
}

#[cfg(test)]
pub(crate) fn run_command_for_test(
    prog: &OsStr,
    args: &[String],
    stdin: Option<&[u8]>,
    timeout: Duration,
    quiesce_timeout: Duration,
) -> Result<Output, CoreError> {
    run_command_bounded(prog, args, stdin, timeout, quiesce_timeout, PIPE_DRAIN_TIMEOUT)
}

pub struct SystemRunner;
impl Runner for SystemRunner {
    fn run(&self, prog: &'static str, args: &[String], stdin: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
        if ![DNF5, RPM, RPMKEYS, GPG, FLATPAK, CURL, SETPRIV, SCAN, SYSTEMCTL, BOOT_BASELINE].contains(&prog) { return Err(CoreError::Invalid("program not allowed")); }
        run_command_bounded(OsStr::new(prog), args, stdin, timeout, QUIESCE_TIMEOUT, PIPE_DRAIN_TIMEOUT)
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
        let res = (|| -> Result<(), CoreError> { f.write_all(bytes)?; f.set_permissions(fs::Permissions::from_mode(mode))?; f.sync_all()?; fs::rename(&tmp, path)?; directory.sync_all()?; Ok(()) })();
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
    #[derive(Debug, Clone)]
    struct FakeProc {
        pid: i32,
        pgid: Option<i32>,
        starttime: u64,
        alive: bool,
        unkillable: bool,
        reaped: bool,
    }

    fn fake_stat_line(
        pid: i32,
        comm: &str,
        ppid: i32,
        pgid: i32,
        sid: i32,
        starttime: u64,
    ) -> String {
        format!(
            "{pid} ({comm}) S {ppid} {pgid} {sid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {starttime}\n"
        )
    }

    struct FakeQuiesceOps {
        now: Duration,
        direct_child_alive: bool,
        direct_child_unkillable: bool,
        procs: Vec<FakeProc>,
        unrelated: Vec<FakeProc>,
        reuse_on_scan: Option<(i32, u64, Option<i32>)>,
        /// Number of initial scans that return empty (simulating non-atomic /proc reparenting race).
        omit_all_scans_remaining: usize,
        /// Optional synthetic entry always returned by scan even after ECHILD.
        phantom_scan_entry: Option<DescendantEntry>,
        advance_on_reap: Option<Duration>,
        advance_on_empty_scan: Option<Duration>,
        scan_calls: usize,
        kill_pid_attempts: Vec<ProcIdentity>,
        kill_pid_calls: Vec<i32>,
        kill_pgid_calls: Vec<i32>,
        reaped_pids: Vec<i32>,
    }

    impl FakeQuiesceOps {
        fn new(procs: Vec<FakeProc>) -> Self {
            Self {
                now: Duration::ZERO,
                direct_child_alive: false,
                direct_child_unkillable: false,
                procs,
                unrelated: Vec::new(),
                reuse_on_scan: None,
                omit_all_scans_remaining: 0,
                phantom_scan_entry: None,
                advance_on_reap: None,
                advance_on_empty_scan: None,
                scan_calls: 0,
                kill_pid_attempts: Vec::new(),
                kill_pid_calls: Vec::new(),
                kill_pgid_calls: Vec::new(),
                reaped_pids: Vec::new(),
            }
        }

        fn lookup_fake(&self, pid: i32) -> ProcLookup {
            if let Some(p) = self.procs.iter().find(|p| !p.reaped && p.pid == pid) {
                return ProcLookup::Found(ProcInfo {
                    pid: p.pid,
                    ppid: 100,
                    pgid: p.pgid.unwrap_or(p.pid),
                    sid: p.pgid.unwrap_or(p.pid),
                    state: if p.alive { 'S' } else { 'Z' },
                    starttime: p.starttime,
                });
            }
            if let Some(u) = self.unrelated.iter().find(|u| u.alive && u.pid == pid) {
                return ProcLookup::Found(ProcInfo {
                    pid: u.pid,
                    ppid: 1,
                    pgid: u.pgid.unwrap_or(u.pid),
                    sid: u.pgid.unwrap_or(u.pid),
                    state: 'S',
                    starttime: u.starttime,
                });
            }
            if let Some(phantom) = self.phantom_scan_entry {
                if phantom.pid == pid {
                    if let Some(starttime) = phantom.starttime {
                        return ProcLookup::Found(ProcInfo {
                            pid: phantom.pid,
                            ppid: 100,
                            pgid: phantom.pgid.unwrap_or(phantom.pid),
                            sid: phantom.pid,
                            state: 'S',
                            starttime,
                        });
                    }
                }
            }
            ProcLookup::NotFound
        }
    }

    impl QuiesceOps for FakeQuiesceOps {
        fn elapsed(&mut self) -> Duration {
            self.now
        }
        fn sleep(&mut self, dur: Duration) {
            self.now = self.now.saturating_add(dur);
        }
        fn kill_pgid(
            &mut self,
            pgid: i32,
            witness: ProcIdentity,
            self_pid: i32,
        ) -> Result<KillOutcome, CoreError> {
            let looked_up = self.lookup_fake(witness.pid);
            validate_and_kill_pgid_with(
                pgid,
                witness,
                self_pid,
                |_| looked_up,
                |pgrp, _sig| {
                    let raw = pgrp.as_raw();
                    self.kill_pgid_calls.push(raw);
                    let mut any_in_pgid = self.direct_child_alive;
                    if self.direct_child_alive && !self.direct_child_unkillable {
                        self.direct_child_alive = false;
                    }
                    for p in &mut self.procs {
                        if !p.reaped && p.pgid == Some(raw) {
                            any_in_pgid = true;
                            if p.alive && !p.unkillable {
                                p.alive = false;
                            }
                        }
                    }
                    for u in &mut self.unrelated {
                        if u.alive && u.pgid == Some(raw) {
                            any_in_pgid = true;
                            if !u.unkillable {
                                u.alive = false;
                            }
                        }
                    }
                    if any_in_pgid { Ok(()) } else { Err(Errno::ESRCH) }
                },
            )
        }
        fn kill_pid(
            &mut self,
            target: ProcIdentity,
            self_pid: i32,
        ) -> Result<KillOutcome, CoreError> {
            self.kill_pid_attempts.push(target);
            let looked_up = self.lookup_fake(target.pid);
            validate_and_kill_pid_with(
                target,
                self_pid,
                |_| looked_up,
                |pid, _sig| {
                    let raw = pid.as_raw();
                    self.kill_pid_calls.push(raw);
                    for p in &mut self.procs {
                        if p.pid == raw && p.alive && !p.unkillable {
                            p.alive = false;
                        }
                    }
                    for u in &mut self.unrelated {
                        if u.pid == raw && u.alive && !u.unkillable {
                            u.alive = false;
                        }
                    }
                    Ok(())
                },
            )
        }
        fn kill_direct_child(&mut self) {
            if !self.direct_child_unkillable {
                self.direct_child_alive = false;
            }
        }
        fn try_reap_direct_child(&mut self) -> Result<bool, CoreError> {
            Ok(!self.direct_child_alive)
        }
        fn scan_descendants(
            &mut self,
            _self_pid: i32,
            _timeout: Duration,
        ) -> Result<Vec<DescendantEntry>, CoreError> {
            self.scan_calls += 1;
            if self.omit_all_scans_remaining > 0 {
                self.omit_all_scans_remaining -= 1;
                if let Some(jump) = self.advance_on_empty_scan.take() {
                    self.now = self.now.saturating_add(jump);
                }
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            for p in &self.procs {
                if !p.reaped {
                    out.push(DescendantEntry {
                        pid: p.pid,
                        pgid: p.pgid,
                        starttime: Some(p.starttime),
                    });
                }
            }
            if let Some(phantom) = self.phantom_scan_entry {
                out.push(phantom);
            }
            if let Some((reuse_pid, new_starttime, new_pgid)) = self.reuse_on_scan.take() {
                for p in &mut self.procs {
                    if p.pid == reuse_pid {
                        p.alive = false;
                        p.reaped = true;
                    }
                }
                self.unrelated.push(FakeProc {
                    pid: reuse_pid,
                    pgid: new_pgid,
                    starttime: new_starttime,
                    alive: true,
                    unkillable: false,
                    reaped: false,
                });
            }
            if out.is_empty() {
                if let Some(jump) = self.advance_on_empty_scan.take() {
                    self.now = self.now.saturating_add(jump);
                }
            }
            Ok(out)
        }
        fn reap_any_children(&mut self, _timeout: Duration) -> Result<ReapStatus, CoreError> {
            if let Some(jump) = self.advance_on_reap.take() {
                self.now = self.now.saturating_add(jump);
            }
            let procs = &mut self.procs;
            let reaped_pids = &mut self.reaped_pids;
            reap_children_nonblocking_with(
                |_pid, _flags| {
                    if let Some(p) = procs.iter_mut().find(|p| !p.reaped && !p.alive) {
                        p.reaped = true;
                        reaped_pids.push(p.pid);
                        return Ok(WaitStatus::Exited(Pid::from_raw(p.pid), 0));
                    }
                    if procs.iter().any(|p| !p.reaped && p.alive) {
                        return Ok(WaitStatus::StillAlive);
                    }
                    Err(Errno::ECHILD)
                },
                || false,
            )
        }
    }

    #[test] fn quiesce_reaper_uses_wall_wait_flag() {
        let mut observed: Vec<(Pid, WaitPidFlag)> = Vec::new();
        let mut seq = VecDeque::from([
            Ok(WaitStatus::Exited(Pid::from_raw(201), 0)),
            Err(Errno::EINTR),
            Err(Errno::ECHILD),
        ]);
        let status = reap_children_nonblocking_with(
            |pid, flags| {
                observed.push((pid, flags));
                seq.pop_front().unwrap()
            },
            || false,
        )
        .unwrap();
        assert_eq!(status, ReapStatus::NoChildren);
        assert_eq!(observed.len(), 3);
        for (pid, flags) in &observed {
            assert_eq!(*pid, Pid::from_raw(-1));
            assert!(flags.contains(WaitPidFlag::WNOHANG));
            #[cfg(target_os = "linux")]
            {
                assert!(flags.contains(WaitPidFlag::__WALL));
                assert_eq!(*flags, WaitPidFlag::WNOHANG | WaitPidFlag::__WALL);
            }
        }

        let mut alive_flags = Vec::new();
        let status2 = reap_children_nonblocking_with(
            |pid, flags| {
                alive_flags.push((pid, flags));
                Ok(WaitStatus::StillAlive)
            },
            || false,
        )
        .unwrap();
        assert_eq!(status2, ReapStatus::ChildrenRemain);
        assert_eq!(alive_flags.len(), 1);
        assert_eq!(alive_flags[0].0, Pid::from_raw(-1));
        assert!(alive_flags[0].1.contains(WaitPidFlag::WNOHANG));
        #[cfg(target_os = "linux")]
        assert!(alive_flags[0].1.contains(WaitPidFlag::__WALL));
    }

    #[test] fn quiesce_skips_sigkill_and_killpg_on_pid_or_pgid_reuse() {
        // Part 1: Real-filesystem /proc/<pid>/stat starttime validation before SIGKILL & killpg.
        let d = tempfile::tempdir().unwrap();
        let proc_root = d.path();
        fs::create_dir_all(proc_root.join("205")).unwrap();
        fs::write(
            proc_root.join("205/stat"),
            fake_stat_line(205, "worker", 100, 200, 200, 11_111),
        )
        .unwrap();

        let target = ProcIdentity { pid: 205, starttime: 11_111 };
        let mut signaled_pids = Vec::new();
        assert_eq!(
            validate_and_kill_pid_with(
                target,
                100,
                |pid| lookup_proc_info(proc_root, pid),
                |pid, _| {
                    signaled_pids.push(pid.as_raw());
                    Ok(())
                },
            )
            .unwrap(),
            KillOutcome::Signaled
        );
        assert_eq!(signaled_pids, vec![205]);

        let mut signaled_pgids = Vec::new();
        assert_eq!(
            validate_and_kill_pgid_with(
                200,
                target,
                100,
                |pid| lookup_proc_info(proc_root, pid),
                |pgrp, _| {
                    signaled_pgids.push(pgrp.as_raw());
                    Ok(())
                },
            )
            .unwrap(),
            KillOutcome::Signaled
        );
        assert_eq!(signaled_pgids, vec![200]);

        // Simulate PID 205 exiting and being recycled to an unrelated process with a new starttime.
        fs::write(
            proc_root.join("205/stat"),
            fake_stat_line(205, "unrelated", 1, 200, 200, 22_222),
        )
        .unwrap();
        signaled_pids.clear();
        signaled_pgids.clear();
        assert_eq!(
            validate_and_kill_pid_with(
                target,
                100,
                |pid| lookup_proc_info(proc_root, pid),
                |pid, _| {
                    signaled_pids.push(pid.as_raw());
                    Ok(())
                },
            )
            .unwrap(),
            KillOutcome::Skipped
        );
        assert_eq!(
            validate_and_kill_pgid_with(
                200,
                target,
                100,
                |pid| lookup_proc_info(proc_root, pid),
                |pgrp, _| {
                    signaled_pgids.push(pgrp.as_raw());
                    Ok(())
                },
            )
            .unwrap(),
            KillOutcome::Skipped
        );
        assert!(signaled_pids.is_empty());
        assert!(signaled_pgids.is_empty());

        // Simulate witness changing PGID (same starttime, different pgid): killpg must skip.
        fs::write(
            proc_root.join("205/stat"),
            fake_stat_line(205, "worker", 100, 999, 999, 11_111),
        )
        .unwrap();
        assert_eq!(
            validate_and_kill_pgid_with(
                200,
                target,
                100,
                |pid| lookup_proc_info(proc_root, pid),
                |pgrp, _| {
                    signaled_pgids.push(pgrp.as_raw());
                    Ok(())
                },
            )
            .unwrap(),
            KillOutcome::Skipped
        );
        assert!(signaled_pgids.is_empty());

        // Simulate vanished PID: both kill_pid and kill_pgid must skip.
        fs::remove_file(proc_root.join("205/stat")).unwrap();
        assert_eq!(
            validate_and_kill_pid_with(
                target,
                100,
                |pid| lookup_proc_info(proc_root, pid),
                |pid, _| {
                    signaled_pids.push(pid.as_raw());
                    Ok(())
                },
            )
            .unwrap(),
            KillOutcome::Skipped
        );
        assert_eq!(
            validate_and_kill_pgid_with(
                200,
                target,
                100,
                |pid| lookup_proc_info(proc_root, pid),
                |pgrp, _| {
                    signaled_pgids.push(pgrp.as_raw());
                    Ok(())
                },
            )
            .unwrap(),
            KillOutcome::Skipped
        );
        assert!(signaled_pids.is_empty());
        assert!(signaled_pgids.is_empty());

        // Part 2: End-to-end quiesce_with_ops with injected PID/PGID reuse between discovery and kill.
        let mut ops = FakeQuiesceOps::new(vec![FakeProc {
            pid: 205,
            pgid: Some(200),
            starttime: 1_000,
            alive: true,
            unkillable: false,
            reaped: false,
        }]);
        ops.reuse_on_scan = Some((205, 9_999, Some(200)));
        assert!(quiesce_with_ops(200, 100, true, None, QUIESCE_TIMEOUT, &mut ops).is_ok());
        assert_eq!(
            ops.kill_pid_attempts,
            vec![ProcIdentity { pid: 205, starttime: 1_000 }]
        );
        assert!(ops.kill_pid_calls.is_empty(), "recycled PID must not receive SIGKILL");
        assert!(ops.kill_pgid_calls.is_empty(), "recycled PGID must not receive killpg");
        assert_eq!(ops.unrelated.len(), 1);
        assert!(ops.unrelated[0].alive, "unrelated process occupying recycled PID/PGID was killed");

        // Part 3: Reaped group with no discovered members must never invoke killpg on recycled PGID.
        let mut recycled_group = FakeQuiesceOps::new(vec![]);
        recycled_group.unrelated.push(FakeProc {
            pid: 200,
            pgid: Some(200),
            starttime: 55_555,
            alive: true,
            unkillable: false,
            reaped: false,
        });
        assert!(quiesce_with_ops(200, 100, true, None, QUIESCE_TIMEOUT, &mut recycled_group).is_ok());
        assert!(recycled_group.kill_pgid_calls.is_empty());
        assert!(recycled_group.unrelated[0].alive);
    }

    #[test] fn quiesce_fails_closed_when_clean_result_arrives_after_deadline() {
        // Case 1: Scan 1 discovers/kills child and reap returns ECHILD before deadline,
        // then final scan returns empty (clean) after crossing the deadline -> must still fail.
        let mut late_scan = FakeQuiesceOps::new(vec![FakeProc {
            pid: 205,
            pgid: Some(200),
            starttime: 100,
            alive: true,
            unkillable: false,
            reaped: false,
        }]);
        late_scan.advance_on_empty_scan = Some(QUIESCE_TIMEOUT);
        let res = quiesce_with_ops(200, 100, true, None, QUIESCE_TIMEOUT, &mut late_scan);
        assert!(matches!(res, Err(CoreError::QuiescenceFailed)));
        assert_eq!(late_scan.scan_calls, 2);
        assert_eq!(late_scan.reaped_pids, vec![205]);
        assert_eq!(late_scan.now, QUIESCE_TIMEOUT);

        // Case 2: Reap returns ECHILD and final scan is empty, but clock crossed deadline during reap.
        let mut late_reap = FakeQuiesceOps::new(vec![FakeProc {
            pid: 205,
            pgid: Some(200),
            starttime: 100,
            alive: true,
            unkillable: false,
            reaped: false,
        }]);
        late_reap.advance_on_reap = Some(QUIESCE_TIMEOUT + Duration::from_millis(1));
        let res2 = quiesce_with_ops(200, 100, true, None, QUIESCE_TIMEOUT, &mut late_reap);
        assert!(matches!(res2, Err(CoreError::QuiescenceFailed)));
        assert!(late_reap.now > QUIESCE_TIMEOUT);

        // Case 3: Mid-walk deadline expiry inside /proc table scan fails closed.
        let d = tempfile::tempdir().unwrap();
        let proc_root = d.path().join("proc");
        for (pid, ppid) in [(100, 1), (200, 100), (201, 200)] {
            fs::create_dir_all(proc_root.join(pid.to_string())).unwrap();
            fs::write(
                proc_root.join(pid.to_string()).join("stat"),
                fake_stat_line(pid, "sh", ppid, 200, 200, 500 + pid as u64),
            )
            .unwrap();
        }
        let mut checks = 0usize;
        let proc_res = read_proc_table_bounded(&proc_root, 100, || {
            checks += 1;
            checks > 2
        });
        assert!(matches!(proc_res, Err(CoreError::QuiescenceFailed)));

        // Case 4: Mid-walk deadline expiry inside cgroup tree walk fails closed.
        let cg_root = d.path().join("cg");
        let cg_sub = cg_root.join("child");
        fs::create_dir_all(&cg_sub).unwrap();
        fs::write(cg_root.join("cgroup.procs"), "100\n").unwrap();
        fs::write(cg_sub.join("cgroup.procs"), "200\n").unwrap();
        let mut cg_checks = 0usize;
        let cg_res = read_cgroup_tree_pids_bounded(&cg_root, || {
            cg_checks += 1;
            cg_checks > 2
        });
        assert!(matches!(cg_res, Err(CoreError::QuiescenceFailed)));

        // Case 5: Best-effort cgroup walk in scan_descendants_in must NOT swallow deadline expiry.
        // First determine how many is_expired() checks happen with no cgroup, then expire right
        // inside the cgroup walk.
        let mut baseline_checks = 0usize;
        let baseline = scan_descendants_in(&proc_root, 100, None, || {
            baseline_checks += 1;
            false
        })
        .unwrap();
        assert_eq!(baseline.len(), 2);
        let mut scan_checks = 0usize;
        let scan_res = scan_descendants_in(&proc_root, 100, Some(&cg_root), || {
            scan_checks += 1;
            scan_checks > baseline_checks
        });
        assert!(matches!(scan_res, Err(CoreError::QuiescenceFailed)));

        // Case 6: Reap returning ECHILD after deadline expiry fails closed.
        let mut reap_checks = 0usize;
        let reap_res = reap_children_nonblocking_with(
            |_pid, _flags| Err(Errno::ECHILD),
            || {
                reap_checks += 1;
                reap_checks >= 2
            },
        );
        assert!(matches!(reap_res, Err(CoreError::QuiescenceFailed)));
    }

    #[test] fn quiesce_rejects_invalid_pgid_and_bounds_wait() {
        let _gate = lock_subprocess_gate();
        let mut child = Command::new("/bin/sh").args(["-c", "exit 0"]).spawn().unwrap();
        let _ = child.wait().unwrap();
        assert!(matches!(quiesce_process_group(0, &mut child, true, None, Duration::from_millis(50), None), Err(CoreError::QuiescenceFailed)));
        assert!(matches!(quiesce_process_group(1, &mut child, true, None, Duration::from_millis(50), None), Err(CoreError::QuiescenceFailed)));
        assert!(matches!(quiesce_process_group(std::process::id(), &mut child, true, None, Duration::from_millis(50), None), Err(CoreError::QuiescenceFailed)));

        // reap_children_nonblocking_with distinguishes ECHILD from StillAlive,
        // tolerates EINTR, bounds per-pass iterations, and fails closed on errors.
        let mut seq = VecDeque::from([
            Ok(WaitStatus::Exited(Pid::from_raw(201), 0)),
            Err(Errno::EINTR),
            Ok(WaitStatus::Exited(Pid::from_raw(202), 0)),
            Err(Errno::ECHILD),
        ]);
        assert_eq!(
            reap_children_nonblocking_with(|_, _| seq.pop_front().unwrap(), || false).unwrap(),
            ReapStatus::NoChildren
        );
        assert!(seq.is_empty());

        assert_eq!(
            reap_children_nonblocking_with(|_, _| Ok(WaitStatus::StillAlive), || false).unwrap(),
            ReapStatus::ChildrenRemain
        );
        assert_eq!(
            reap_children_nonblocking_with(
                |_, _| Ok(WaitStatus::Exited(Pid::from_raw(300), 0)),
                || false
            )
            .unwrap(),
            ReapStatus::ChildrenRemain
        );
        assert!(matches!(
            reap_children_nonblocking_with(|_, _| Err(Errno::EINVAL), || false),
            Err(CoreError::QuiescenceFailed)
        ));

        // Happy path: same-pgid descendant killed and reaped to ECHILD + empty final scan.
        let mut clean = FakeQuiesceOps::new(vec![
            FakeProc {
                pid: 205,
                pgid: Some(200),
                starttime: 100,
                alive: true,
                unkillable: false,
                reaped: false,
            },
        ]);
        assert!(quiesce_with_ops(200, 100, true, None, QUIESCE_TIMEOUT, &mut clean).is_ok());
        assert_eq!(clean.reaped_pids, vec![205]);
        assert_eq!(clean.now, Duration::ZERO);
    }
    #[test] fn quiesce_scan_race_injection_kills_reaps_or_fails_closed() {
        // Case 1: Transient P-M16 reparenting race.
        // Intermediate parent P (201, pgid 200) exited while detached setsid()
        // writer W (300, pgid 300) reparented to the runner. Scan 1 omits both
        // (returning empty), yet waitpid(-1, WNOHANG | __WALL) reaps P and returns
        // StillAlive (not ECHILD) because W is alive. The loop must repeat,
        // discover W on scan 2, SIGKILL + reap W to ECHILD, and fail closed.
        let mut ops = FakeQuiesceOps::new(vec![
            FakeProc { pid: 201, pgid: Some(200), starttime: 101, alive: false, unkillable: false, reaped: false },
            FakeProc { pid: 300, pgid: Some(300), starttime: 102, alive: true, unkillable: false, reaped: false },
        ]);
        ops.omit_all_scans_remaining = 1;
        let res = quiesce_with_ops(200, 100, true, None, QUIESCE_TIMEOUT, &mut ops);
        assert!(matches!(res, Err(CoreError::QuiescenceFailed)));
        assert_eq!(ops.kill_pid_calls, vec![300]);
        assert_eq!(ops.reaped_pids, vec![201, 300]);
        assert!(ops.procs.iter().all(|p| !p.alive && p.reaped));
        assert_eq!(ops.scan_calls, 3);
        assert_eq!(ops.now, QUIESCE_POLL);

        // Case 2: Persistent scan omission.
        // Injected scan omits reparented child W (300) on EVERY call. Even though
        // every scan returns empty, waitpid(-1, WNOHANG | __WALL) never returns
        // ECHILD, so quiescence must NEVER be declared and fails closed when the
        // bounded deadline expires.
        let mut persistent = FakeQuiesceOps::new(vec![
            FakeProc { pid: 300, pgid: Some(300), starttime: 103, alive: true, unkillable: false, reaped: false },
        ]);
        persistent.omit_all_scans_remaining = usize::MAX;
        let res2 = quiesce_with_ops(200, 100, true, None, QUIESCE_TIMEOUT, &mut persistent);
        assert!(matches!(res2, Err(CoreError::QuiescenceFailed)));
        assert_eq!(persistent.now, QUIESCE_TIMEOUT);
        assert!(persistent.kill_pid_calls.is_empty());
        assert!(persistent.scan_calls > 1);
    }
    #[test] fn quiesce_fails_closed_when_child_unkillable_within_deadline() {
        // Case 1: Unkillable same-pgid child (e.g., stuck in D-state) refuses SIGKILL
        // so waitpid(-1, WNOHANG | __WALL) never returns ECHILD within QUIESCE_TIMEOUT (10s).
        let mut ops = FakeQuiesceOps::new(vec![
            FakeProc { pid: 400, pgid: Some(200), starttime: 104, alive: true, unkillable: true, reaped: false },
        ]);
        let res = quiesce_with_ops(200, 100, true, None, QUIESCE_TIMEOUT, &mut ops);
        assert!(matches!(res, Err(CoreError::QuiescenceFailed)));
        assert_eq!(ops.now, QUIESCE_TIMEOUT);
        assert!(ops.kill_pid_calls.len() > 1);
        assert!(ops.kill_pid_calls.iter().all(|&pid| pid == 400));

        // Case 2: Unkillable direct child (child_reaped == false) cannot be reaped
        // before the deadline.
        let mut direct = FakeQuiesceOps::new(vec![]);
        direct.direct_child_alive = true;
        direct.direct_child_unkillable = true;
        let res2 = quiesce_with_ops(200, 100, false, None, QUIESCE_TIMEOUT, &mut direct);
        assert!(matches!(res2, Err(CoreError::QuiescenceFailed)));
        assert_eq!(direct.now, QUIESCE_TIMEOUT);

        // Case 3: ECHILD returned, but final scan still observes a descendant
        // (e.g., best-effort cgroup.procs survivor) until the deadline.
        let mut phantom = FakeQuiesceOps::new(vec![]);
        phantom.phantom_scan_entry = Some(DescendantEntry { pid: 500, pgid: None, starttime: Some(5000) });
        let res3 = quiesce_with_ops(200, 100, true, None, Duration::from_millis(25), &mut phantom);
        assert!(matches!(res3, Err(CoreError::QuiescenceFailed)));
        assert_eq!(phantom.now, Duration::from_millis(25));
        assert!(phantom.kill_pid_calls.contains(&500));
    }
    #[test] fn race_injected_scan_on_real_detached_child_still_kills_and_reaps() {
        let _gate = lock_subprocess_gate();
        ensure_child_subreaper().unwrap();

        struct KillOnDrop(Option<i32>);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                if let Some(pid) = self.0 {
                    let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
                    let _ = reap_children_nonblocking(|| false);
                }
            }
        }

        struct OmittingRealOps<'a> {
            inner: RealQuiesceOps<'a>,
            remaining_omissions: usize,
            omitted_count: usize,
        }
        impl QuiesceOps for OmittingRealOps<'_> {
            fn elapsed(&mut self) -> Duration { self.inner.elapsed() }
            fn sleep(&mut self, dur: Duration) { self.inner.sleep(dur); }
            fn kill_pgid(
                &mut self,
                pgid: i32,
                witness: ProcIdentity,
                self_pid: i32,
            ) -> Result<KillOutcome, CoreError> {
                self.inner.kill_pgid(pgid, witness, self_pid)
            }
            fn kill_pid(
                &mut self,
                target: ProcIdentity,
                self_pid: i32,
            ) -> Result<KillOutcome, CoreError> {
                self.inner.kill_pid(target, self_pid)
            }
            fn kill_direct_child(&mut self) { self.inner.kill_direct_child(); }
            fn try_reap_direct_child(&mut self) -> Result<bool, CoreError> {
                self.inner.try_reap_direct_child()
            }
            fn scan_descendants(
                &mut self,
                self_pid: i32,
                timeout: Duration,
            ) -> Result<Vec<DescendantEntry>, CoreError> {
                if self.remaining_omissions > 0 {
                    self.remaining_omissions -= 1;
                    self.omitted_count += 1;
                    return Ok(Vec::new());
                }
                self.inner.scan_descendants(self_pid, timeout)
            }
            fn reap_any_children(&mut self, timeout: Duration) -> Result<ReapStatus, CoreError> {
                self.inner.reap_any_children(timeout)
            }
        }

        let d = tempfile::tempdir().unwrap();
        let ready = d.path().join("ready");
        let target = d.path().join("boot.marker");
        let pid_file = d.path().join("detached.pid");
        let script = r#"PATH=/usr/bin:/bin
(
    setsid /bin/sh -c '
        printf "%s\n" "$$" > "$3"
        : > "$1"
        sleep 2
        printf "late-write\n" > "$2"
    ' _ "$1" "$2" "$3" </dev/null >/dev/null 2>&1 &
)
i=0
while [ ! -f "$1" ] && [ "$i" -lt 200 ]; do
    sleep 0.01
    i=$((i + 1))
done
exit 0
"#;
        let args = vec![
            "-c".into(),
            script.into(),
            "_".into(),
            ready.to_string_lossy().into_owned(),
            target.to_string_lossy().into_owned(),
            pid_file.to_string_lossy().into_owned(),
        ];
        let mut child = Command::new("/bin/sh")
            .args(&args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin")
            .env("LC_ALL", "C.UTF-8")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pgid = child.id();
        let status = child.wait().unwrap();
        assert!(status.success());
        assert!(ready.exists(), "detached setsid writer never started");
        let w_pid: i32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        let mut guard = KillOnDrop(Some(w_pid));

        let self_pid = i32::try_from(std::process::id()).unwrap();
        let mut ops = OmittingRealOps {
            inner: RealQuiesceOps::new(&mut child, None),
            remaining_omissions: 3,
            omitted_count: 0,
        };
        let res = quiesce_with_ops(pgid, self_pid, true, None, QUIESCE_TIMEOUT, &mut ops);
        assert!(
            matches!(res, Err(CoreError::QuiescenceFailed)),
            "expected QuiescenceFailed after race-injected scan omissions, got {res:?}"
        );
        assert_eq!(ops.omitted_count, 3);
        assert_eq!(
            kill(Pid::from_raw(w_pid), None::<Signal>),
            Err(Errno::ESRCH),
            "detached setsid writer survived race-injected quiescence"
        );
        assert!(!target.exists());
        guard.0 = None;
    }
    #[test] fn proc_stat_and_cgroup_parsers_handle_edge_cases() {
        // Process name containing spaces, nested parentheses, and non-UTF-8 bytes,
        // including field 22 (starttime).
        let mut raw = b"4242 (weird (proc) ".to_vec();
        raw.extend_from_slice(&[0xff, 0xfe]);
        raw.extend_from_slice(
            b" ) S 1000 5000 5000 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 987654\n",
        );
        let parsed = parse_proc_stat(4242, &raw).unwrap();
        assert_eq!(
            parsed,
            ProcInfo { pid: 4242, ppid: 1000, pgid: 5000, sid: 5000, state: 'S', starttime: 987654 }
        );
        assert!(parse_proc_stat(9999, &raw).is_none());
        assert!(parse_proc_stat(0, &raw).is_none());
        // Truncated stat missing field 22 (starttime) must be rejected.
        assert!(parse_proc_stat(4242, b"4242 (short) S 1000 5000 5000 0 -1\n").is_none());

        // Descendant tree walk finds multi-level descendants and tolerates cycles.
        let mut table = BTreeMap::new();
        for info in [
            ProcInfo { pid: 100, ppid: 1, pgid: 100, sid: 100, state: 'S', starttime: 1 },
            ProcInfo { pid: 200, ppid: 100, pgid: 200, sid: 100, state: 'S', starttime: 2 },
            ProcInfo { pid: 300, ppid: 200, pgid: 300, sid: 300, state: 'S', starttime: 3 },
            ProcInfo { pid: 400, ppid: 100, pgid: 400, sid: 400, state: 'S', starttime: 4 },
            ProcInfo { pid: 500, ppid: 1, pgid: 500, sid: 500, state: 'S', starttime: 5 },
            ProcInfo { pid: 600, ppid: 601, pgid: 600, sid: 600, state: 'S', starttime: 6 },
            ProcInfo { pid: 601, ppid: 600, pgid: 600, sid: 600, state: 'S', starttime: 7 },
        ] {
            table.insert(info.pid, info);
        }
        let desc_pids: Vec<i32> = collect_descendants(&table, 100).into_iter().map(|p| p.pid).collect();
        assert_eq!(desc_pids, vec![200, 400, 300]);

        // Cgroup v2 parsing accepts valid non-root paths and rejects root/traversal.
        assert_eq!(
            parse_cgroup_v2_rel_path("0::/system.slice/avalonos-autoupdate.service\n"),
            Some(PathBuf::from("system.slice/avalonos-autoupdate.service"))
        );
        assert_eq!(
            parse_cgroup_v2_rel_path("1:name=systemd:/foo\n0::/user.slice/app-a\\x2db.scope\n"),
            Some(PathBuf::from("user.slice/app-a\\x2db.scope"))
        );
        for bad in ["0::/\n", "0::/a/../b\n", "0::relative\n", "1:cpu:/foo\n", "0::/bad\0path\n"] {
            assert_eq!(parse_cgroup_v2_rel_path(bad), None, "accepted {bad:?}");
        }

        // Dedicated cgroup detection activates only when self_pid is the sole member,
        // and tree scanning discovers processes in nested sub-cgroups.
        let d = tempfile::tempdir().unwrap();
        let cg_file = d.path().join("cgroup");
        let cg_mount = d.path().join("sys_cgroup");
        let svc_dir = cg_mount.join("system.slice/avalonos-autoupdate.service");
        let sub_dir = svc_dir.join("child");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(&cg_file, "0::/system.slice/avalonos-autoupdate.service\n").unwrap();
        fs::write(svc_dir.join("cgroup.procs"), "100\n").unwrap();
        fs::write(sub_dir.join("cgroup.procs"), "").unwrap();
        assert_eq!(detect_dedicated_cgroup_dir_in(&cg_file, &cg_mount, 100), Some(svc_dir.clone()));

        fs::write(sub_dir.join("cgroup.procs"), "777\n").unwrap();
        assert_eq!(detect_dedicated_cgroup_dir_in(&cg_file, &cg_mount, 100), None);
        let tree_pids = read_cgroup_tree_pids(&svc_dir).unwrap();
        assert_eq!(tree_pids, BTreeSet::from([100, 777]));

        fs::write(sub_dir.join("cgroup.procs"), "not-a-pid\n").unwrap();
        assert!(matches!(read_cgroup_tree_pids(&svc_dir), Err(CoreError::QuiescenceFailed)));
    }
    #[test] fn detached_setsid_delayed_writer_detected_killed_and_fails_closed() {
        let cases = [
            // Transaction exits 0 after spawning a double-forked setsid() writer with closed stdio.
            (
                r#"PATH=/usr/bin:/bin
(
    setsid /bin/sh -c '
        printf "%s\n" "$$" > "$3"
        : > "$1"
        sleep 1
        printf "late-write\n" > "$2"
    ' _ "$1" "$2" "$3" </dev/null >/dev/null 2>&1 &
)
i=0
while [ ! -f "$1" ] && [ "$i" -lt 200 ]; do
    sleep 0.01
    i=$((i + 1))
done
exit 0
"#,
                Duration::from_secs(10),
            ),
            // Transaction times out after spawning a double-forked setsid() writer with closed stdio.
            (
                r#"PATH=/usr/bin:/bin
(
    setsid /bin/sh -c '
        printf "%s\n" "$$" > "$3"
        : > "$1"
        sleep 1
        printf "late-write\n" > "$2"
    ' _ "$1" "$2" "$3" </dev/null >/dev/null 2>&1 &
)
sleep 10
"#,
                Duration::from_millis(500),
            ),
            // Transaction is killed with SIGKILL after spawning a double-forked setsid() writer.
            (
                r#"PATH=/usr/bin:/bin
(
    setsid /bin/sh -c '
        printf "%s\n" "$$" > "$3"
        : > "$1"
        sleep 1
        printf "late-write\n" > "$2"
    ' _ "$1" "$2" "$3" </dev/null >/dev/null 2>&1 &
)
i=0
while [ ! -f "$1" ] && [ "$i" -lt 200 ]; do
    sleep 0.01
    i=$((i + 1))
done
kill -9 "$$"
"#,
                Duration::from_secs(10),
            ),
        ];

        for (script, timeout) in cases {
            let d = tempfile::tempdir().unwrap();
            let ready = d.path().join("ready");
            let target = d.path().join("boot.marker");
            let pid_file = d.path().join("detached.pid");
            let args = vec![
                "-c".into(),
                script.into(),
                "_".into(),
                ready.to_string_lossy().into_owned(),
                target.to_string_lossy().into_owned(),
                pid_file.to_string_lossy().into_owned(),
            ];
            let res = run_command_for_test(
                OsStr::new("/bin/sh"),
                &args,
                None,
                timeout,
                QUIESCE_TIMEOUT,
            );
            assert!(
                matches!(res, Err(CoreError::QuiescenceFailed)),
                "expected QuiescenceFailed for detached setsid descendant, got {res:?}"
            );
            assert!(ready.exists(), "detached setsid writer never started");
            let gpid: i32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
            assert_eq!(
                kill(Pid::from_raw(gpid), None::<Signal>),
                Err(Errno::ESRCH),
                "detached setsid writer still alive after quiescence return"
            );
            assert!(!target.exists());
            std::thread::sleep(Duration::from_millis(1200));
            assert!(!target.exists(), "detached setsid writer wrote marker after return");
        }
    }
    #[test] fn process_group_quiesces_surviving_delayed_writer_on_timeout() {
        let d = tempfile::tempdir().unwrap();
        let ready = d.path().join("ready");
        let target = d.path().join("boot.marker");
        let pid_file = d.path().join("grandchild.pid");
        let script = r#"PATH=/usr/bin:/bin
(
    : > "$1"
    sleep 1
    printf 'late-write\n' > "$2"
) >/dev/null 2>&1 &
printf '%s\n' "$!" > "$3"
sleep 10
"#;
        let args = vec![
            "-c".into(),
            script.into(),
            "_".into(),
            ready.to_string_lossy().into_owned(),
            target.to_string_lossy().into_owned(),
            pid_file.to_string_lossy().into_owned(),
        ];
        let res = run_command_for_test(
            OsStr::new("/bin/sh"),
            &args,
            None,
            Duration::from_millis(500),
            QUIESCE_TIMEOUT,
        );
        assert!(matches!(res, Err(CoreError::Timeout)));
        assert!(ready.exists(), "delayed writer never started before timeout");
        let gpid: i32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        assert_eq!(
            nix::sys::signal::kill(Pid::from_raw(gpid), None::<Signal>),
            Err(Errno::ESRCH),
            "delayed writer still alive after timeout return"
        );
        assert!(!target.exists());
        std::thread::sleep(Duration::from_millis(1200));
        assert!(!target.exists(), "surviving delayed writer wrote after timeout");
    }
    #[test] fn process_group_quiesces_surviving_delayed_writer_on_signal_exit() {
        let d = tempfile::tempdir().unwrap();
        let ready = d.path().join("ready");
        let target = d.path().join("boot.marker");
        let pid_file = d.path().join("grandchild.pid");
        let script = r#"PATH=/usr/bin:/bin
(
    : > "$1"
    sleep 1
    printf 'late-write\n' > "$2"
) >/dev/null 2>&1 &
printf '%s\n' "$!" > "$3"
i=0
while [ ! -f "$1" ] && [ "$i" -lt 200 ]; do
    sleep 0.01
    i=$((i + 1))
done
kill -9 "$$"
"#;
        let args = vec![
            "-c".into(),
            script.into(),
            "_".into(),
            ready.to_string_lossy().into_owned(),
            target.to_string_lossy().into_owned(),
            pid_file.to_string_lossy().into_owned(),
        ];
        let out = run_command_for_test(
            OsStr::new("/bin/sh"),
            &args,
            None,
            Duration::from_secs(10),
            QUIESCE_TIMEOUT,
        ).unwrap();
        assert_eq!(out.status.signal(), Some(9));
        assert!(ready.exists(), "delayed writer never started before signal");
        let gpid: i32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        assert_eq!(
            nix::sys::signal::kill(Pid::from_raw(gpid), None::<Signal>),
            Err(Errno::ESRCH),
            "delayed writer still alive after killed child returned"
        );
        assert!(!target.exists());
        std::thread::sleep(Duration::from_millis(1200));
        assert!(!target.exists(), "surviving delayed writer wrote after child was killed");
    }
    #[test] fn dnf5_spawn_uses_027_umask_and_restores_helper_umask() {
        use std::os::unix::fs::MetadataExt;
        use std::process::{Command, Stdio};
        use nix::sys::stat::{umask, Mode};
        // Isolate process-wide umask changes in a child test process so parallel tests are unaffected.
        const MARKER: &str = "AVALON_TEST_CORE_UMASK_CHILD";
        if std::env::var_os(MARKER).is_none() {
            // Quiescence fails closed if any other child is live. Hold the same
            // gate as run_command_bounded for the whole probe process.
            let _gate = lock_subprocess_gate();
            let exe = std::env::current_exe().unwrap();
            let status = Command::new(&exe)
                .arg("dnf5_spawn_uses_027_umask_and_restores_helper_umask")
                .env(MARKER, "1")
                .status()
                .unwrap();
            assert!(status.success(), "child umask test failed");
            return;
        }
        let private = Mode::S_IRWXG | Mode::S_IRWXO; // 0o077
        let _ = umask(private);
        assert_eq!(child_umask(DNF5), Some(Mode::S_IWGRP | Mode::S_IRWXO));
        for prog in [RPM, RPMKEYS, FLATPAK, CURL, SETPRIV, SCAN, SYSTEMCTL, BOOT_BASELINE] {
            assert_eq!(child_umask(prog), None, "{prog} must not inherit the dnf5 umask");
        }
        let read_current_umask = || {
            let current = umask(private);
            let _ = umask(current);
            current
        };
        let mut dnf_probe = Command::new("/bin/sh");
        dnf_probe.args(["-c", "umask"]).stdout(Stdio::piped()).stderr(Stdio::null());
        let dnf_out = spawn_with_umask(DNF5, &mut dnf_probe).unwrap().wait_with_output().unwrap();
        assert!(dnf_out.status.success());
        assert_eq!(String::from_utf8_lossy(&dnf_out.stdout).trim(), "0027");
        assert_eq!(read_current_umask(), private);

        let mut other_probe = Command::new("/bin/sh");
        other_probe.args(["-c", "umask"]).stdout(Stdio::piped()).stderr(Stdio::null());
        let other_out = spawn_with_umask(RPM, &mut other_probe).unwrap().wait_with_output().unwrap();
        assert!(other_out.status.success());
        assert_eq!(String::from_utf8_lossy(&other_out.stdout).trim(), "0077");
        assert_eq!(read_current_umask(), private);

        let mut bad = Command::new("/nonexistent-avalonos-umask-test");
        assert!(spawn_with_umask(DNF5, &mut bad).is_err());
        assert_eq!(read_current_umask(), private);

        let d = tempfile::tempdir().unwrap();
        write_config_atomic(d.path(), Path::new("/etc-test.conf"), b"ok\n", 0o644).unwrap();
        assert_eq!(fs::metadata(d.path().join("etc-test.conf")).unwrap().mode() & 0o777, 0o644);
        fs::create_dir_all(d.path().join("var/lib/avalonos")).unwrap();
        history_append(d.path(), &serde_json::json!({"umask": "077"})).unwrap();
        assert_eq!(fs::metadata(d.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap().mode() & 0o777, 0o600);
    }
}
