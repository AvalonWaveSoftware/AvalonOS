//! Root-owned typist. Opens /dev/uinput only for an authorized run.
//!
//! Hardening (P-L28): every connection gets a 2 s read deadline in total, an
//! oversize request is refused as soon as the 4 KiB cap is exceeded (without
//! waiting for EOF), at most MAX_CONN connections are handled at once, and a
//! peer that is not authorized for any session is refused before its payload is
//! read. Typing runs are serialized.
//!
//! Fairness (P-L32): the accept loop reads SO_PEERCRED before a worker is
//! spawned and admits at most PER_UID_MAX connections per uid; the last
//! RESERVED_SLOTS of the MAX_CONN slots are kept for the uid that owns the
//! active seat0 session, so a flood by another local user cannot starve it.
//!
//! M-3: right before every key press the run re-checks the logind session and
//! then the kernel's active VT (see session.rs), so a VT switch stops typing
//! before logind has noticed it.
//!
//! 0.3.1: typing starts only once no Ctrl/Shift/Alt/Super key is physically
//! held (EVIOCGKEY, see modifiers.rs; reply HELD after MOD_WAIT), a modifier
//! pressed mid-run aborts the run, the text is normalized first
//! (normalize.rs) and the uinput device is kept between runs.
//!
//! Authorization (P-M6): see session.rs. The peer identity is SO_PEERCRED (uid,
//! pid); when the kernel supports SO_PEERPIDFD the pid is bound to a pidfd (so a
//! reused pid cannot be confused with the peer) and a run is aborted if the peer
//! process exits.

use zeroize::Zeroizing;
use std::{
    env, fs,
    io::{self, Read, Write},
    mem,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "test-hooks")]
use crate::sink::FileSink;
use crate::{
    modifiers, normalize,
    session::{self, Checker, SessionState},
    sink::{self, KeySink},
    uinput::Device,
};

pub const RUN_CAP: usize = 4096;
/// Total time a connection has to deliver its whole request.
pub const READ_DEADLINE: Duration = Duration::from_secs(2);
/// Connections handled at the same time; one more is refused at once.
pub const MAX_CONN: usize = 8;
/// Connections one peer uid may hold at the same time (P-L32).
pub const PER_UID_MAX: usize = 2;
/// Slots only the active seat0 user may use once the others are taken (P-L32).
pub const RESERVED_SLOTS: usize = 2;

const SO_PEERPIDFD: libc::c_int = 77;

struct SocketGuard(PathBuf);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn socket_path() -> PathBuf {
    env::var_os("AVALONOS_AUTOTYPER_INJECT_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/avalonos-autotyper/inject.sock"))
}

fn signals() -> io::Result<OwnedFd> {
    // SAFETY: sigset is initialized by sigemptyset; signalfd receives a valid set.
    unsafe {
        let mut set = mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// The connecting process: kernel-reported uid and pid, plus a pidfd when the
/// kernel provides one.
struct Peer {
    uid: u32,
    pid: i32,
    pidfd: Option<OwnedFd>,
}

impl Peer {
    fn exited(&self) -> bool {
        match &self.pidfd {
            None => false,
            Some(fd) => {
                let mut p = [libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
                // SAFETY: p describes the live pidfd; a zero timeout never blocks.
                unsafe { libc::poll(p.as_mut_ptr(), 1, 0) > 0 && p[0].revents & libc::POLLIN != 0 }
            }
        }
    }
}

/// Pid recorded in /proc/self/fdinfo for a pidfd.
fn pidfd_pid(fd: &OwnedFd) -> Option<i32> {
    let text = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    text.lines().find_map(|l| l.strip_prefix("Pid:")).and_then(|v| v.trim().parse().ok())
}

fn peer_of(stream: &UnixStream) -> io::Result<Peer> {
    #[cfg(feature = "test-hooks")]
    if let Some(uid) = session::test_peer_uid() {
        return Ok(Peer { uid, pid: 0, pidfd: None });
    }
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred/len are the SO_PEERCRED value and length; the stream is a connected Unix socket.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || len as usize != mem::size_of::<libc::ucred>() || cred.pid <= 0 {
        return Err(io::Error::last_os_error());
    }
    let mut fd: libc::c_int = -1;
    let mut flen = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: fd/flen are the SO_PEERPIDFD value and length; kernels without it return ENOPROTOOPT.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            &mut fd as *mut _ as *mut libc::c_void,
            &mut flen,
        )
    };
    let pidfd = if rc == 0 && fd >= 0 {
        // SAFETY: the kernel returned a new descriptor that we now own.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        // The pidfd must name the same process SO_PEERCRED reported.
        if pidfd_pid(&owned) != Some(cred.pid) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "peer pid mismatch"));
        }
        Some(owned)
    } else {
        None
    };
    Ok(Peer { uid: cred.uid, pid: cred.pid, pidfd })
}

fn reply(stream: &mut UnixStream, status: &[u8]) {
    let _ = stream.write_all(status);
    let _ = stream.flush();
}

enum Request {
    Data(Zeroizing<Vec<u8>>),
    Oversize,
    TimedOut,
}

/// Reads until EOF, but never longer than READ_DEADLINE in total and never more
/// than the cap plus the verb; oversize is reported as soon as it is seen.
fn read_request(stream: &mut UnixStream, start: Instant) -> io::Result<Request> {
    // The typed text passes through here: both buffers are wiped on every exit.
    let mut data = Zeroizing::new(Vec::new());
    let mut buf = Zeroizing::new([0u8; 1024]);
    loop {
        let Some(left) = READ_DEADLINE.checked_sub(start.elapsed()).filter(|d| !d.is_zero()) else {
            return Ok(Request::TimedOut);
        };
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut buf[..]) {
            Ok(0) => return Ok(Request::Data(data)),
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if data.len() > b"TYPE\n".len() + RUN_CAP {
                    return Ok(Request::Oversize);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                return Ok(Request::TimedOut)
            }
            Err(e) => return Err(e),
        }
    }
}

/// (initial delay, per-key delay). Hooks shorten both so gates stay fast.
fn delays() -> (Duration, Duration) {
    if session::test_sink().is_some() {
        (Duration::from_millis(20), Duration::from_millis(1))
    } else {
        (sink::INITIAL_DELAY, sink::KEY_DELAY)
    }
}

/// 0.3.1: the uinput keyboard is created on the first run and kept for the
/// life of the service, so the compositor already knows it when a later run
/// starts (a device created per run could lose its first keys on a busy
/// machine). Runs are serialized, so the lock is never contended.
static DEVICE: Mutex<Option<Device>> = Mutex::new(None);

struct SharedUinput(std::sync::MutexGuard<'static, Option<Device>>);
impl Drop for SharedUinput {
    fn drop(&mut self) {
        if let Some(dev) = self.0.as_mut() {
            for key in crate::keymap::keys() {
                if dev.event(key, false).is_err() {
                    *self.0 = None;
                    break;
                }
            }
        }
    }
}
impl KeySink for SharedUinput {
    fn event(&mut self, key: u16, pressed: bool) -> io::Result<()> {
        let dev = self.0.as_mut().ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        let r = dev.event(key, pressed);
        if r.is_err() {
            // A broken device is recreated by the next run.
            *self.0 = None;
        }
        r
    }
}

fn make_sink() -> io::Result<Box<dyn KeySink>> {
    #[cfg(feature = "test-hooks")]
    if let Some(path) = session::test_sink() {
        return Ok(Box::new(FileSink::new(&path)?));
    }
    let mut guard = match DEVICE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = None;
            DEVICE.clear_poison();
            guard
        }
    };
    if guard.is_none() {
        *guard = Some(Device::new()?);
    }
    Ok(Box::new(SharedUinput(guard)))
}

/// Allowed now? Same session id as `start` when given, and the peer has not
/// vanished. Any error counts as "not allowed".
fn authorized(checker: &mut Checker, peer: &Peer, expected_id: Option<&str>) -> Option<SessionState> {
    match checker.state(peer.uid) {
        Ok(s) if s.allowed(peer.uid, expected_id) => Some(s),
        _ => None,
    }
}

struct Ctx {
    stop: Arc<AtomicBool>,
    typing: Arc<AtomicBool>,
}

struct TypingGuard(Arc<AtomicBool>);
impl Drop for TypingGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn type_run(bytes: &[u8], ctx: &Ctx, checker: &mut Checker, peer: &Peer, start: &SessionState) -> io::Result<&'static [u8]> {
    // 0.3.1: CRLF, trailing newline (never Enter), browser punctuation.
    let (text, _skipped) = normalize::normalize(bytes);
    if text.is_empty() {
        return Ok(b"OK\n");
    }
    // 0.3.1: never type while Ctrl/Shift/Alt/Super is physically held (the
    // user is often still holding Ctrl from Ctrl+1). Wait for the release, up
    // to MOD_WAIT; still held -> HELD and nothing is typed. Keyboard state that
    // cannot be read fails closed.
    let Ok(mut mods) = modifiers::open() else {
        eprintln!("keyboard state unavailable");
        return Ok(b"REFUSED\n");
    };
    let limit = modifiers::wait_limit();
    let waited = Instant::now();
    loop {
        if ctx.stop.load(Ordering::SeqCst) || peer.exited() {
            return Ok(b"ABORTED\n");
        }
        match mods.held() {
            Ok(false) => break,
            Ok(true) => {}
            Err(_) => {
                eprintln!("keyboard state unavailable");
                return Ok(b"REFUSED\n");
            }
        }
        if waited.elapsed() >= limit {
            return Ok(b"HELD\n");
        }
        thread::sleep(modifiers::MOD_POLL);
    }
    let Ok(caps) = mods.caps_lock() else {
        eprintln!("keyboard state unavailable");
        return Ok(b"REFUSED\n");
    };
    let mut sink = make_sink()?;
    let (initial, per_key) = delays();
    let mut aborted = false;
    sink::type_text(sink.as_mut(), &text, caps, &mut |_| {}, initial, per_key, &mut || {
        // Re-checked before EVERY key: stop request, peer gone, and the peer
        // user's display session must still be the same allowed session.
        // M-3: the kernel's active VT is checked after logind, right before the
        // press, because the kernel switches VT before logind reports it.
        // 0.3.1: last, no modifier may be held (a modifier pressed mid-run
        // aborts, so an injected key never combines into a hotkey).
        let ok = !ctx.stop.load(Ordering::SeqCst)
            && !peer.exited()
            && authorized(checker, peer, Some(&start.id)).map(|s| checker.on_session_vt(&s)).unwrap_or(false)
            && matches!(mods.held(), Ok(false));
        if !ok {
            aborted = true;
            true
        } else {
            false
        }
    })?;
    drop(sink);
    Ok(if aborted { b"ABORTED\n" } else { b"OK\n" })
}

fn handle(mut stream: UnixStream, ctx: &Ctx) -> io::Result<()> {
    let started = Instant::now();
    let _ = stream.set_write_timeout(Some(READ_DEADLINE));
    let peer = match peer_of(&stream) {
        Ok(p) => p,
        Err(_) => return Ok(reply(&mut stream, b"REFUSED\n")),
    };
    let mut checker = match Checker::new() {
        Ok(c) => c,
        Err(_) => return Ok(reply(&mut stream, b"REFUSED\n")),
    };
    // Refuse peers without an authorized session BEFORE reading their payload.
    let Some(pre) = authorized(&mut checker, &peer, None) else {
        return Ok(reply(&mut stream, b"REFUSED\n"));
    };
    if peer.pid > 0 && checker.peer_in_other_session(peer.pid, &pre.id) {
        return Ok(reply(&mut stream, b"REFUSED\n"));
    }
    let data = match read_request(&mut stream, started)? {
        Request::Data(d) => d,
        Request::Oversize | Request::TimedOut => return Ok(reply(&mut stream, b"REFUSED\n")),
    };
    let Some(payload) = data.strip_prefix(b"TYPE\n") else {
        return Ok(reply(&mut stream, b"REFUSED\n"));
    };
    if payload.is_empty() || payload.len() > RUN_CAP {
        return Ok(reply(&mut stream, b"REFUSED\n"));
    }
    // The session may have changed while the payload arrived.
    let Some(state) = authorized(&mut checker, &peer, Some(&pre.id)) else {
        return Ok(reply(&mut stream, b"REFUSED\n"));
    };
    if !checker.on_session_vt(&state) {
        return Ok(reply(&mut stream, b"REFUSED\n")); // another VT is in front
    }
    if ctx.typing.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return Ok(reply(&mut stream, b"REFUSED\n")); // busy: runs are serialized
    }
    let _guard = TypingGuard(ctx.typing.clone());
    let status = type_run(payload, ctx, &mut checker, &peer, &state).unwrap_or(b"ABORTED\n");
    reply(&mut stream, status);
    Ok(())
}

/// Peer uid for admission only (the worker re-reads full credentials).
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    if let Some(uid) = session::test_peer_uid() {
        return Some(uid);
    }
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred/len are the SO_PEERCRED value and length; the stream is a connected Unix socket.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (rc == 0 && len as usize == mem::size_of::<libc::ucred>()).then_some(cred.uid)
}

/// Live connections, in total and per uid (P-L32).
#[derive(Default)]
struct Slots {
    total: usize,
    per_uid: HashMap<u32, usize>,
}

/// Admission decision. `seat_uid` is asked only when the free slots are down
/// to the reserved ones.
fn admit(slots: &mut Slots, uid: u32, seat_uid: impl FnOnce() -> Option<u32>) -> bool {
    let mine = slots.per_uid.get(&uid).copied().unwrap_or(0);
    if slots.total >= MAX_CONN || mine >= PER_UID_MAX {
        return false;
    }
    if slots.total >= MAX_CONN - RESERVED_SLOTS && seat_uid() != Some(uid) {
        return false;
    }
    slots.total += 1;
    *slots.per_uid.entry(uid).or_insert(0) += 1;
    true
}

fn release(slots: &Mutex<Slots>, uid: u32) {
    let mut s = slots.lock().unwrap_or_else(|e| e.into_inner());
    s.total = s.total.saturating_sub(1);
    if let Some(n) = s.per_uid.get_mut(&uid) {
        *n -= 1;
        if *n == 0 {
            s.per_uid.remove(&uid);
        }
    }
}

struct SlotGuard(Arc<Mutex<Slots>>, u32);
impl Drop for SlotGuard {
    fn drop(&mut self) {
        release(&self.0, self.1);
    }
}

fn bind_socket(path: &Path) -> io::Result<(UnixListener, SocketGuard)> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            // SAFETY: getuid has no preconditions.
            if !meta.file_type().is_socket() || meta.uid() != unsafe { libc::getuid() } {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "socket path is not owned socket"));
            }
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, "socket in use"));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    // Auth is by uid via logind; seat users must be able to connect.
    let _ = fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o666));
    listener.set_nonblocking(true)?;
    Ok((listener, SocketGuard(path.to_path_buf())))
}

pub fn run() -> io::Result<()> {
    // SAFETY: prctl and setrlimit take documented scalars and a valid rlimit pointer.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            return Err(io::Error::last_os_error());
        }
        libc::umask(0o077);
    }
    let signal = signals()?;
    let path = socket_path();
    let (listener, _guard) = bind_socket(&path)?;
    let ctx = Arc::new(Ctx { stop: Arc::new(AtomicBool::new(false)), typing: Arc::new(AtomicBool::new(false)) });
    let slots = Arc::new(Mutex::new(Slots::default()));
    eprintln!("inject started");
    loop {
        let mut fds = [
            libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: signal.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: fds points to two initialized pollfd entries for live descriptors.
        let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if result < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if fds[1].revents & libc::POLLIN != 0 {
            break;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // Admission before any worker or logind work (P-L32): the
                    // total cap, the per-uid cap and the seat user's reserve.
                    let admitted = match peer_uid(&stream) {
                        Some(uid) => {
                            let mut sl = slots.lock().unwrap_or_else(|e| e.into_inner());
                            admit(&mut sl, uid, session::seat0_active_uid).then_some(uid)
                        }
                        None => None,
                    };
                    let Some(uid) = admitted else {
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                        reply(&mut stream, b"REFUSED\n");
                        continue;
                    };
                    let (c, guard) = (ctx.clone(), SlotGuard(slots.clone(), uid));
                    let spawned = thread::Builder::new().stack_size(512 * 1024).spawn(move || {
                        let _guard = guard;
                        if let Err(e) = handle(stream, &c) {
                            eprintln!("error: errno {}", e.raw_os_error().unwrap_or(0));
                        }
                    });
                    // On a spawn failure the closure (and the guard) is dropped: slot released.
                    drop(spawned);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
    // Stop typing between keys, then give workers a moment to finish.
    ctx.stop.store(true, Ordering::SeqCst);
    let until = Instant::now() + Duration::from_secs(3);
    while slots.lock().map(|s| s.total).unwrap_or(0) > 0 && Instant::now() < until {
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_are_what_the_gates_expect() {
        assert_eq!(RUN_CAP, 4096);
        assert_eq!(MAX_CONN, 8);
        assert_eq!(READ_DEADLINE, Duration::from_secs(2));
        assert_eq!(PER_UID_MAX, 2);
        assert_eq!(RESERVED_SLOTS, 2);
    }

    #[test]
    fn per_uid_cap_and_seat_reserve() {
        let mut s = Slots::default();
        let seat = || Some(1000);
        // A flooding uid gets at most PER_UID_MAX slots.
        assert!(admit(&mut s, 2000, seat));
        assert!(admit(&mut s, 2000, seat));
        assert!(!admit(&mut s, 2000, seat));
        // Other non-seat uids fill up to MAX_CONN - RESERVED_SLOTS.
        for uid in [2001, 2001, 2002, 2002] {
            assert!(admit(&mut s, uid, seat));
        }
        assert_eq!(s.total, MAX_CONN - RESERVED_SLOTS);
        assert!(!admit(&mut s, 2003, seat), "reserved slots are for the seat user");
        // The seat user still gets in, up to its own per-uid cap.
        assert!(admit(&mut s, 1000, seat));
        assert!(admit(&mut s, 1000, seat));
        assert!(!admit(&mut s, 1000, seat));
        assert_eq!(s.total, MAX_CONN);
        // Release frees the slot and the per-uid count.
        let m = Mutex::new(s);
        release(&m, 2000);
        let mut s = m.into_inner().unwrap();
        assert_eq!(s.per_uid.get(&2000), Some(&1));
        assert!(!admit(&mut s, 2004, seat));
        assert!(admit(&mut s, 2000, || None) == false);
    }

    #[test]
    fn seat_lookup_only_when_reserve_reached() {
        let mut s = Slots::default();
        assert!(admit(&mut s, 5, || panic!("seat looked up too early")));
    }
}
