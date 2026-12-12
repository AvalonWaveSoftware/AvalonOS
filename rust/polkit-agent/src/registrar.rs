//! Components for a future registrar. This module is not yet wired to a binary.
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::sync::mpsc;
use std::process::{Command, Stdio};

use polkit_agent::{HelperMessage, MAX_FRAME, RequestEvent, RequestState, parse_helper_line, read_helper_line};
use zeroize::Zeroizing;
use zbus::zvariant::OwnedValue;

pub type Identity = (String, HashMap<String, OwnedValue>);

pub fn valid_session_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Resolve only correctly typed unix-user UIDs; never accept a supplied user name.
pub fn identity_names(identities: &[Identity]) -> Vec<String> {
    let mut names = Vec::new();
    for (kind, fields) in identities.iter().take(256) {
        if kind != "unix-user" { continue; }
        let Some(uid) = fields.get("uid").and_then(|v| u32::try_from(v).ok()) else { continue; };
        if let Ok(Some(user)) = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)) {
            if valid_user(&user.name) && !names.contains(&user.name) { names.push(user.name); }
        }
    }
    names
}

fn valid_user(user: &str) -> bool {
    !user.is_empty() && user.len() <= 256 && !user.starts_with('-')
        && !user.chars().any(|c| c.is_control() || c == ':' || c == '/' || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

fn valid_line(value: &str) -> bool {
    value.len() <= MAX_FRAME && !value.contains(['\n', '\r', '\0'])
}

/// Helper protocol is deliberately separate so a fake runner can exercise the flow.
pub trait HelperRunner {
    fn authenticate(&mut self, user: &str, cookie: &str, password: &str) -> Result<(), ()>;
}

pub fn request<R: HelperRunner>(runner: &mut R, names: &[String], user: &str,
    cookie: &str, password: Zeroizing<String>) -> Result<(), ()> {
    let mut state = RequestState::WaitingForPrompt;
    if !names.iter().any(|name| name == user) || !valid_user(user)
        || !valid_line(cookie) || !valid_line(&password) {
        state.transition(RequestEvent::PromptFailed).map_err(|_| ())?;
        return Err(());
    }
    state = state.transition(RequestEvent::PromptSubmitted).map_err(|_| ())?;
    let result = runner.authenticate(user, cookie, &password);
    let event = if result.is_ok() { RequestEvent::HelperSucceeded } else { RequestEvent::HelperFailed };
    state.transition(event).map_err(|_| ())?;
    result
}

pub struct SystemHelper { job: Arc<Job> }

impl HelperRunner for SystemHelper {
    fn authenticate(&mut self, user: &str, cookie: &str, password: &str) -> Result<(), ()> {
        if !valid_user(user) || !valid_line(cookie) || !valid_line(password) { return Err(()); }
        let mut command = Command::new("/usr/lib/polkit-1/polkit-agent-helper-1");
        command.arg(user).env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        run_helper(&self.job, &mut command, cookie, password, Duration::from_secs(30))
    }
}

// Nonblocking descriptors ensure the worker can always stop even if another
// process inherited a pipe. The channel also bounds the caller's wait.
struct DeadlinePipe<T> { pipe: T, job: Arc<Job>, deadline: Instant }
impl<T> DeadlinePipe<T> {
    fn ready(&self) -> io::Result<()> {
        if self.job.cancelled.load(Ordering::SeqCst) || Instant::now() >= self.deadline {
            Err(io::Error::new(io::ErrorKind::TimedOut, "helper deadline or cancellation"))
        } else { Ok(()) }
    }
    fn retry(&self) { std::thread::sleep(self.deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(5))); }
}
impl<T: Read> Read for DeadlinePipe<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            self.ready()?;
            match self.pipe.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => self.retry(),
                result => return result,
            }
        }
    }
}
impl<T: Write> Write for DeadlinePipe<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            self.ready()?;
            match self.pipe.write(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => self.retry(),
                result => return result,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> { self.ready()?; self.pipe.flush() }
}
fn nonblocking(fd: &impl AsFd) -> Result<(), ()> {
    use nix::fcntl::{fcntl, FcntlArg, OFlag};
    let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(|_| ())?;
    fcntl(fd, FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK)).map_err(|_| ())?;
    Ok(())
}

fn run_helper(job: &Arc<Job>, command: &mut Command, cookie: &str, password: &str, timeout: Duration) -> Result<(), ()> {
    let deadline = Instant::now().checked_add(timeout).ok_or(())?;
    job.start(command)?;
    let result = (|| {
        let (input, output) = {
            let mut slot = job.child.lock().map_err(|_| ())?;
            let child = slot.as_mut().ok_or(())?;
            (child.stdin.take().ok_or(())?, child.stdout.take().ok_or(())?)
        };
        nonblocking(&input)?;
        nonblocking(&output)?;
        let worker_job = job.clone();
        let cookie = cookie.to_owned();
        let password = Zeroizing::new(password.to_owned());
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new().spawn(move || {
            let mut input = DeadlinePipe { pipe: input, job: worker_job.clone(), deadline };
            let mut output = DeadlinePipe { pipe: output, job: worker_job, deadline };
            let result = helper_exchange(&mut input, &mut output, &cookie, &password);
            let _ = sender.send(result);
        }).map_err(|_| ())?;
        let exchange = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())).unwrap_or(Err(()));
        if exchange.is_err() || Instant::now() >= deadline { job.cancel(); }
        let joined = worker.join().map_err(|_| ());
        if exchange.is_err() || joined.is_err() || Instant::now() >= deadline { Err(()) } else { Ok(()) }
    })();
    if result.is_err() { job.cancel(); }
    let status = job.finish(Some(deadline));
    if result.is_ok() && status.is_ok() { Ok(()) } else { Err(()) }
}

fn helper_exchange(input: &mut impl Write, output: &mut impl Read, cookie: &str, password: &str) -> Result<(), ()> {
    input.write_all(cookie.as_bytes()).and_then(|()| input.write_all(b"\n"))
        .and_then(|()| input.flush()).map_err(|_| ())?;
    let mut prompted = false;
    // Bound the number of helper messages as well as the size of each line.
    for _ in 0..256 {
        let line = read_helper_line(&mut *output).map_err(|_| ())?;
        match parse_helper_line(&line).map_err(|_| ())? {
            HelperMessage::PromptSecret(_) if !prompted => {
                input.write_all(password.as_bytes()).and_then(|()| input.write_all(b"\n"))
                    .and_then(|()| input.flush()).map_err(|_| ())?;
                prompted = true;
            }
            HelperMessage::Info(_) | HelperMessage::Error(_) => {},
            HelperMessage::Success if prompted => return Ok(()),
            _ => return Err(()),
        }
    }
    Err(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake { called: bool, succeeds: bool }
    impl HelperRunner for Fake {
        fn authenticate(&mut self, _: &str, _: &str, _: &str) -> Result<(), ()> {
            self.called = true;
            if self.succeeds { Ok(()) } else { Err(()) }
        }
    }
    #[test]
    fn session_validation() {
        for s in ["", "a-b", "../1", "é", "1\n"] { assert!(!valid_session_id(s)); }
        for s in ["1", "c42", "AbC123"] { assert!(valid_session_id(s)); }
    }
    #[test]
    fn filters_identity_kind_and_uid_type() {
        let uid = nix::unistd::Uid::current().as_raw();
        let mut fields = HashMap::new();
        fields.insert("uid".to_owned(), OwnedValue::from(uid));
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok().flatten();
        let identities = vec![("unix-user".to_owned(), fields), ("unix-group".to_owned(), HashMap::new()),
            ("unix-user".to_owned(), HashMap::new())];
        let expected: Vec<String> = user.into_iter().map(|u| u.name).filter(|n| valid_user(n)).collect();
        assert_eq!(identity_names(&identities), expected);
    }
    #[test]
    fn flow_rejects_unknown_user_and_handles_helper_outcomes() {
        let names = vec!["alice".to_string()];
        let mut fake = Fake { called: false, succeeds: true };
        assert!(request(&mut fake, &names, "mallory", "cookie", Zeroizing::new("secret".into())).is_err());
        assert!(!fake.called);
        assert!(request(&mut fake, &names, "alice", "cookie", Zeroizing::new("secret".into())).is_ok());
        fake.succeeds = false;
        assert!(request(&mut fake, &names, "alice", "cookie", Zeroizing::new("secret".into())).is_err());
    }
    #[test]
    fn helper_requires_one_secret_prompt_and_success() {
        let mut input = Vec::new();
        assert!(helper_exchange(&mut input, &mut &b"PAM_PROMPT_ECHO_OFF Password: \nSUCCESS\n"[..], "c", "p").is_ok());
        assert_eq!(input, b"c\np\n");
        assert!(helper_exchange(&mut Vec::new(), &mut &b"SUCCESS\n"[..], "c", "p").is_err());
        assert!(helper_exchange(&mut Vec::new(), &mut &b"PAM_PROMPT_ECHO_ON User: \n"[..], "c", "p").is_err());
    }
}

// The prompt needs a controlling terminal, but Alacritty attaches its child's
// standard streams to the PTY. A small in-terminal bridge preserves those
// streams for the framed protocol while /dev/tty remains available to the UI.
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use serde::Deserialize;

const AGENT_PATH: &str = "/usr/libexec/avalonos/avalonos-polkit-agent";
const PROMPT_PATH: &str = "/usr/libexec/avalonos/avalonos-polkit-prompt";
const OBJECT: &str = "/org/avalonos/PolkitAgent";
static NEXT: AtomicU64 = AtomicU64::new(0);

type Lock = nix::fcntl::Flock<File>;

fn runtime_dir() -> Result<PathBuf, ()> {
    let path = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").ok_or(())?);
    if !path.is_absolute() { return Err(()); }
    let dir = OpenOptions::new().read(true).custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC).open(&path).map_err(|_| ())?;
    let meta = dir.metadata().map_err(|_| ())?;
    if meta.uid() != nix::unistd::Uid::current().as_raw() || meta.mode() & 0o7777 != 0o700 { return Err(()); }
    Ok(path)
}

fn acquire_lock() -> Result<Lock, ()> {
    acquire_lock_at(&runtime_dir()?)
}

fn acquire_lock_at(path: &Path) -> Result<Lock, ()> {
    let dir = OpenOptions::new().read(true).custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC).open(path).map_err(|_| ())?;
    let meta = dir.metadata().map_err(|_| ())?;
    if meta.uid() != nix::unistd::Uid::current().as_raw() || meta.mode() & 0o7777 != 0o700 { return Err(()); }
    let flags = nix::fcntl::OFlag::O_RDWR | nix::fcntl::OFlag::O_CREAT | nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_CLOEXEC;
    let fd = nix::fcntl::openat(&dir, "avalonos-polkit-agent.lock", flags, nix::sys::stat::Mode::from_bits_truncate(0o600)).map_err(|_| ())?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.is_file() || meta.uid() != nix::unistd::Uid::current().as_raw() || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600 { return Err(()); }
    nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock).map_err(|_| ())
}

fn session_id() -> Result<String, ()> {
    if let Ok(id) = std::env::var("XDG_SESSION_ID") {
        if valid_session_id(&id) { return Ok(id); }
    }
    let value = fs::read_to_string("/proc/self/sessionid").map_err(|_| ())?;
    let id = value.trim();
    if !valid_session_id(id) || id == "4294967295" { return Err(()); }
    Ok(id.to_owned())
}

fn stop_lxpolkit() -> Result<(), ()> {
    let uid = nix::unistd::Uid::current().as_raw();
    let mut found = false;
    for entry in fs::read_dir("/proc").map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        if !entry.file_name().to_string_lossy().bytes().all(|c| c.is_ascii_digit()) { continue; }
        let path = entry.path();
        let Ok(meta) = fs::metadata(&path) else { continue };
        if meta.uid() == uid && fs::read_to_string(path.join("comm")).ok().is_some_and(|s| s.trim_end() == "lxpolkit") { found = true; break; }
    }
    if found {
        let status = Command::new("/usr/bin/systemctl").args(["--user", "stop", "avalonos-polkit-lxpolkit.service"])
            .env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
            .env("XDG_RUNTIME_DIR", runtime_dir()?).status().map_err(|_| ())?;
        if !status.success() { return Err(()); }
    }
    Ok(())
}

#[derive(Default)]
struct Job { cancelled: AtomicBool, child: Mutex<Option<std::process::Child>>, stream: Mutex<Option<UnixStream>> }
impl Job {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(stream) = self.stream.lock() {
            if let Some(stream) = stream.as_ref() { let _ = stream.shutdown(std::net::Shutdown::Both); }
        }
        if let Ok(mut child) = self.child.lock() {
            if let Some(child) = child.as_mut() { let _ = child.kill(); }
        }
    }
    fn start(&self, command: &mut Command) -> Result<(), ()> {
        let mut slot = self.child.lock().map_err(|_| ())?;
        if self.cancelled.load(Ordering::SeqCst) { return Err(()); }
        *slot = Some(command.spawn().map_err(|_| ())?);
        Ok(())
    }
    fn finish(&self, deadline: Option<Instant>) -> Result<(), ()> {
        loop {
            if deadline.is_some_and(|end| Instant::now() >= end) {
                self.cancel();
                // Take ownership before waiting: cancellation never waits on this lock.
                let mut child = self.child.lock().map_err(|_| ())?.take().ok_or(())?;
                let _ = child.kill();
                let _ = child.wait().map_err(|_| ())?;
                return Err(());
            }
            {
                let mut slot = self.child.lock().map_err(|_| ())?;
                let child = slot.as_mut().ok_or(())?;
                match child.try_wait() {
                    Ok(Some(status)) => {
                        *slot = None;
                        return if status.success() && !self.cancelled.load(Ordering::SeqCst)
                            && deadline.is_none_or(|end| Instant::now() < end) { Ok(()) } else { Err(()) };
                    }
                    Ok(None) => {},
                    Err(_) => {
                        let mut child = slot.take().ok_or(())?;
                        drop(slot);
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(());
                    }
                }
            }
            let delay = deadline.map_or(Duration::from_millis(50), |end| end.saturating_duration_since(Instant::now()).min(Duration::from_millis(50)));
            std::thread::sleep(delay);
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(untagged)]
enum Response { Submit { user: String, password: String }, Cancel { cancel: bool } }

struct SocketDir(PathBuf);
impl Drop for SocketDir { fn drop(&mut self) { let _ = fs::remove_file(self.0.join("socket")); let _ = fs::remove_dir(&self.0); } }

fn prompt(job: &Job, message: &str, action_id: &str, names: &[String]) -> Result<(String, Zeroizing<String>), ()> {
    let root = runtime_dir()?;
    let dir = root.join(format!("avalonos-polkit-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let mut builder = fs::DirBuilder::new();
    use std::os::unix::fs::DirBuilderExt;
    builder.mode(0o700).create(&dir).map_err(|_| ())?;
    let guard = SocketDir(dir);
    let socket = guard.0.join("socket");
    let listener = UnixListener::bind(&socket).map_err(|_| ())?;
    listener.set_nonblocking(true).map_err(|_| ())?;
    let mut command = Command::new("/usr/bin/alacritty");
    command.args(["--class", "org.avalonos.polkit", "-e", AGENT_PATH, "--prompt-bridge"]).arg(&socket)
        .env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8");
    for key in ["XDG_RUNTIME_DIR", "WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "HOME", "XDG_CONFIG_HOME"] {
        if let Some(value) = std::env::var_os(key) { command.env(key, value); }
    }
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    job.start(&mut command)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut stream = loop {
        if job.cancelled.load(Ordering::SeqCst) || Instant::now() >= deadline { job.cancel(); let _ = job.finish(None); return Err(()); }
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => { job.cancel(); let _ = job.finish(None); return Err(()); }
        }
    };
    *job.stream.lock().map_err(|_| ())? = Some(stream.try_clone().map_err(|_| ())?);
    let result = (|| {
        stream.set_read_timeout(Some(Duration::from_secs(300))).map_err(|_| ())?;
        let payload = serde_json::to_vec(&serde_json::json!({"message":message,"action_id":action_id,"identities":names})).map_err(|_| ())?;
        polkit_agent::write_frame(&mut stream, &payload).map_err(|_| ())?;
        let bytes = read_secret_frame(&mut stream)?;
        let response: Response = serde_json::from_slice(&bytes).map_err(|_| ())?;
        match response { Response::Submit { user, password } => Ok((user, Zeroizing::new(password))), Response::Cancel { cancel } => { let _ = cancel; Err(()) } }
    })();
    if let Ok(mut slot) = job.stream.lock() { *slot = None; }
    if result.is_err() { job.cancel(); }
    if job.finish(None).is_err() { return Err(()); }
    result
}

fn read_secret_frame(mut input: impl Read) -> Result<Zeroizing<Vec<u8>>, ()> {
    let mut header = [0; 4];
    input.read_exact(&mut header).map_err(|_| ())?;
    let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| ())?;
    if len > MAX_FRAME { return Err(()); }
    let mut bytes = Zeroizing::new(vec![0; len]);
    input.read_exact(&mut bytes).map_err(|_| ())?;
    Ok(bytes)
}

fn bridge(path: &Path) -> Result<(), ()> {
    let root = runtime_dir()?;
    let parent = path.parent().ok_or(())?;
    if parent.parent() != Some(root.as_path()) || path.file_name().and_then(|s| s.to_str()) != Some("socket") { return Err(()); }
    let meta = fs::symlink_metadata(parent).map_err(|_| ())?;
    if !meta.is_dir() || meta.uid() != nix::unistd::Uid::current().as_raw() || meta.permissions().mode() & 0o7777 != 0o700 { return Err(()); }
    let mut stream = UnixStream::connect(path).map_err(|_| ())?;
    let request = polkit_agent::read_frame(&mut stream).map_err(|_| ())?;
    let mut child = Command::new(PROMPT_PATH).env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| ())?;
    let result = (|| {
        let mut stdin = child.stdin.take().ok_or(())?;
        polkit_agent::write_frame(&mut stdin, &request).map_err(|_| ())?;
        drop(stdin);
        let response = read_secret_frame(child.stdout.take().ok_or(())?)?;
        polkit_agent::write_frame(&mut stream, &response).map_err(|_| ())
    })();
    if result.is_err() { let _ = child.kill(); }
    let status = child.wait().map_err(|_| ())?;
    if result.is_ok() && status.success() { Ok(()) } else { Err(()) }
}

struct Completion { result: Option<Result<(), ()>>, waker: Option<Waker> }
struct Work(Arc<Mutex<Completion>>);
impl Future for Work {
    type Output = Result<(), ()>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Ok(mut state) = self.0.lock() else { return Poll::Ready(Err(())) };
        if let Some(result) = state.result.take() { Poll::Ready(result) }
        else { state.waker = Some(cx.waker().clone()); Poll::Pending }
    }
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.PolicyKit1.Error")]
enum AgentError { Failed(String) }
fn failed() -> AgentError { AgentError::Failed("Authentication failed".into()) }

struct Agent { owner: String, jobs: Arc<Mutex<HashMap<String, Arc<Job>>>> }
#[zbus::interface(name = "org.freedesktop.PolicyKit1.AuthenticationAgent")]
impl Agent {
    async fn begin_authentication(&self, action_id: String, message: String, icon_name: String,
        details: HashMap<String, String>, cookie: String, identities: Vec<Identity>,
        #[zbus(header)] header: zbus::message::Header<'_>) -> Result<(), AgentError> {
        if header.sender().map(|s| s.as_str()) != Some(self.owner.as_str()) ||
            action_id.len() > MAX_FRAME || message.len() > MAX_FRAME || icon_name.len() > MAX_FRAME ||
            details.len() > 256 || details.iter().any(|(k, v)| k.len() > MAX_FRAME || v.len() > MAX_FRAME) || identities.len() > 256 || cookie.is_empty() || !valid_line(&cookie) {
            return Err(failed());
        }
        let names = identity_names(&identities);
        if names.is_empty() { return Err(failed()); }
        let job = Arc::new(Job::default());
        {
            let mut jobs = self.jobs.lock().map_err(|_| failed())?;
            if jobs.len() >= 32 || jobs.contains_key(&cookie) { return Err(failed()); }
            jobs.insert(cookie.clone(), job.clone());
        }
        let completion = Arc::new(Mutex::new(Completion { result: None, waker: None }));
        let result_slot = completion.clone();
        let jobs = self.jobs.clone();
        std::thread::spawn(move || {
            let result = prompt(&job, &message, &action_id, &names).and_then(|(user, password)| {
                request(&mut SystemHelper { job: job.clone() }, &names, &user, &cookie, password)
            });
            if let Ok(mut jobs) = jobs.lock() { jobs.remove(&cookie); }
            if let Ok(mut state) = result_slot.lock() {
                state.result = Some(result);
                if let Some(waker) = state.waker.take() { waker.wake(); }
            }
        });
        Work(completion).await.map_err(|_| failed())
    }

    fn cancel_authentication(&self, cookie: String, #[zbus(header)] header: zbus::message::Header<'_>) -> Result<(), AgentError> {
        if header.sender().map(|s| s.as_str()) != Some(self.owner.as_str()) || !valid_line(&cookie) { return Err(failed()); }
        let jobs = self.jobs.lock().map_err(|_| failed())?;
        if let Some(job) = jobs.get(&cookie) { job.cancel(); }
        Ok(())
    }
}

pub fn run() -> Result<(), ()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--can-fallback" { return acquire_lock().map(|_| ()); }
    if args.len() == 2 && args[0] == "--prompt-bridge" { return bridge(Path::new(&args[1])); }
    if !args.is_empty() { return Err(()); }
    let _lock = acquire_lock()?;
    stop_lxpolkit()?;
    let session = session_id()?;
    let connection = zbus::blocking::Connection::system().map_err(|_| ())?;
    let dbus = zbus::blocking::Proxy::new(&connection, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus").map_err(|_| ())?;
    let owner: String = dbus.call("GetNameOwner", &("org.freedesktop.PolicyKit1",)).map_err(|_| ())?;
    let agent = Agent { owner: owner.clone(), jobs: Arc::new(Mutex::new(HashMap::new())) };
    connection.object_server().at(OBJECT, agent).map_err(|_| ())?;
    let authority = zbus::blocking::Proxy::new(&connection, "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority").map_err(|_| ())?;
    let mut fields = HashMap::new();
    fields.insert("session-id", zbus::zvariant::Value::from(session.as_str()));
    let subject = ("unix-session", fields);
    let path = zbus::zvariant::ObjectPath::try_from(OBJECT).map_err(|_| ())?;
    let _: () = authority.call("RegisterAuthenticationAgent", &(subject, "C.UTF-8", path)).map_err(|_| ())?;
    loop {
        std::thread::sleep(Duration::from_secs(5));
        let current: String = dbus.call("GetNameOwner", &("org.freedesktop.PolicyKit1",)).map_err(|_| ())?;
        if current != owner { return Err(()); }
    }
}

#[cfg(test)]
mod registrar_integration_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn helper_command(script: &str) -> Command {
        let mut command = Command::new("/usr/bin/python3");
        command.args(["-u", "-c", script]).env_clear()
            .env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        command
    }

    #[test]
    fn helper_deadline_kills_and_reaps_a_stalled_child() {
        let job = Arc::new(Job::default());
        let runner_job = job.clone();
        let started = Instant::now();
        let runner = std::thread::spawn(move || {
            let mut command = Command::new("/bin/sleep");
            command.arg("10").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
            run_helper(&runner_job, &mut command, "cookie", "secret", Duration::from_millis(250))
        });
        let pid = loop {
            if let Some(pid) = job.child.lock().unwrap().as_ref().map(|c| c.id()) { break pid; }
            assert!(started.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(runner.join().unwrap().is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(job.child.lock().unwrap().is_none());
        assert_eq!(nix::sys::wait::waitpid(nix::unistd::Pid::from_raw(pid as i32), Some(nix::sys::wait::WaitPidFlag::WNOHANG)), Err(nix::errno::Errno::ECHILD));
    }

    #[test]
    fn helper_success_and_late_output() {
        let success = "import sys; sys.stdin.readline(); print('PAM_PROMPT_ECHO_OFF Password: ', flush=True); sys.stdin.readline(); print('SUCCESS', flush=True)";
        let late = "import sys,time; sys.stdin.readline(); time.sleep(1); print('PAM_PROMPT_ECHO_OFF Password: ', flush=True); sys.stdin.readline(); print('SUCCESS', flush=True)";
        let job = Arc::new(Job::default());
        assert!(run_helper(&job, &mut helper_command(success), "cookie", "secret", Duration::from_secs(3)).is_ok());
        let job = Arc::new(Job::default());
        assert!(run_helper(&job, &mut helper_command(late), "cookie", "secret", Duration::from_millis(200)).is_err());
        assert!(job.child.lock().unwrap().is_none());
        let hanging_exit = "import sys,time; sys.stdin.readline(); print('PAM_PROMPT_ECHO_OFF Password: ', flush=True); sys.stdin.readline(); print('SUCCESS', flush=True); time.sleep(10)";
        let job = Arc::new(Job::default());
        assert!(run_helper(&job, &mut helper_command(hanging_exit), "cookie", "secret", Duration::from_millis(300)).is_err());
        assert!(job.child.lock().unwrap().is_none());
    }

    #[test]
    fn cancellation_interrupts_helper_wait() {
        let job = Arc::new(Job::default());
        let runner_job = job.clone();
        let started = Instant::now();
        let runner = std::thread::spawn(move || {
            let mut command = Command::new("/bin/sleep");
            command.arg("10").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
            run_helper(&runner_job, &mut command, "cookie", "secret", Duration::from_secs(5))
        });
        loop {
            if job.child.lock().unwrap().is_some() { break; }
            assert!(started.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(5));
        }
        job.cancel();
        assert!(runner.join().unwrap().is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(job.child.lock().unwrap().is_none());
    }

    #[test]
    fn lock_is_exclusive_and_rejects_symlinks() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let first = acquire_lock_at(dir.path()).map_err(|_| "lock failed")?;
        assert!(acquire_lock_at(dir.path()).is_err());
        drop(first);
        assert!(acquire_lock_at(dir.path()).is_ok());
        fs::remove_file(dir.path().join("avalonos-polkit-agent.lock"))?;
        symlink("elsewhere", dir.path().join("avalonos-polkit-agent.lock"))?;
        assert!(acquire_lock_at(dir.path()).is_err());
        Ok(())
    }

    #[test]
    fn secret_frames_are_bounded_and_truncation_fails() {
        assert!(read_secret_frame(&u32::MAX.to_be_bytes()[..]).is_err());
        assert!(read_secret_frame(&[0, 0, 0, 2, 1][..]).is_err());
        assert_eq!(read_secret_frame(&[0, 0, 0, 1, 42][..]).ok().as_deref().map(|v| v.as_slice()), Some(&[42][..]));
    }
}
