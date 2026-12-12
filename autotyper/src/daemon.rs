use std::{env, fs, io::{self, Read, Write}, net::Shutdown, os::{fd::{AsRawFd, FromRawFd, OwnedFd}, unix::{fs::{FileTypeExt, MetadataExt}, net::{UnixListener, UnixStream}}}, path::PathBuf, process::{Child, Command, Stdio}, thread, time::Duration};
use zeroize::Zeroizing;
use crate::{proto::{self, Request}, store::{Clock, Store, CAP}};
#[cfg(feature = "test-hooks")]
use crate::sink::{self, FileSink};

struct BootClock;
impl Clock for BootClock { fn now(&self) -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is a valid writable timespec and CLOCK_BOOTTIME is supported on Linux.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 { return Duration::ZERO; }
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
} }
fn socket_path() -> io::Result<PathBuf> {
    if let Some(path) = env::var_os("AVALONOS_AUTOTYPER_SOCKET") { return Ok(path.into()); }
    env::var_os("XDG_RUNTIME_DIR").map(|p| PathBuf::from(p).join("avalonos-autotyper.sock")).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "runtime directory unavailable"))
}
pub fn connect() -> io::Result<UnixStream> { UnixStream::connect(socket_path()?) }
struct SocketGuard(PathBuf);
impl Drop for SocketGuard { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }
struct Watcher(Option<Child>);
impl Drop for Watcher { fn drop(&mut self) { if let Some(child) = &mut self.0 { let _ = child.kill(); let _ = child.wait(); } } }
fn signals() -> io::Result<OwnedFd> {
    // SAFETY: sigset is initialized by sigemptyset and the calls operate on valid pointers.
    unsafe {
        let mut set = std::mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&mut set); libc::sigaddset(&mut set, libc::SIGTERM); libc::sigaddset(&mut set, libc::SIGINT);
        if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) < 0 { return Err(io::Error::last_os_error()); }
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(OwnedFd::from_raw_fd(fd)) }
    }
}
/// True when SIGTERM/SIGINT is waiting on the signalfd (checked between keys
/// so `systemctl --user stop` interrupts a long typing run).
#[cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
fn signal_pending(signal: &OwnedFd) -> bool {
    let mut fd = libc::pollfd { fd: signal.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: fd points to one initialized pollfd for a live descriptor; timeout 0.
    unsafe { libc::poll(&mut fd, 1, 0) > 0 && fd.revents & libc::POLLIN != 0 }
}
fn peer_ok(stream: &UnixStream) -> bool {
    // SAFETY: cred and length are writable, correctly sized, and stream is a live Unix socket.
    unsafe {
        let mut cred = std::mem::zeroed::<libc::ucred>(); let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) == 0 && len as usize == std::mem::size_of::<libc::ucred>() && cred.uid == libc::getuid()
    }
}

fn inject_path() -> Option<PathBuf> {
    if let Some(path) = env::var_os("AVALONOS_AUTOTYPER_INJECT_SOCKET") { return Some(path.into()); }
    let default = PathBuf::from("/run/avalonos-autotyper/inject.sock");
    if default.exists() { Some(default) } else { None }
}
#[cfg(feature = "test-hooks")]
fn local_test_sink() -> Option<std::ffi::OsString> {
    if !crate::session::hooks_enabled() { return None; }
    let sink = env::var_os("AVALONOS_AUTOTYPER_TEST_SINK")?;
    if inject_path().is_some() { return None; }
    Some(sink)
}
fn forward_inject(bytes: &[u8]) -> io::Result<()> {
    let path = inject_path().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "inject socket"))?;
    let mut stream = UnixStream::connect(path)?;
    stream.write_all(b"TYPE\n")?;
    stream.write_all(bytes)?;
    stream.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    // A refusal closes with our payload unread, which can surface as ECONNRESET
    // after the reply was delivered; the bytes read so far are what counts.
    let _ = stream.read_to_end(&mut reply);
    if reply == b"OK\n" { eprintln!("typed"); }
    else if reply == b"ABORTED\n" { eprintln!("typing interrupted"); notify("Typing stopped."); }
    else if reply == b"HELD\n" { eprintln!("typing cancelled: modifier keys held"); notify("Release Ctrl, Shift, Alt and Super, then press Ctrl+1 again."); }
    else { eprintln!("typing unavailable"); }
    Ok(())
}
/// Desktop notification with a FIXED text (never the captured text). Best
/// effort: no notification daemon or no notify-send is not an error.
fn notify(body: &str) {
    #[cfg(feature = "test-hooks")]
    let program = env::var_os("AVALONOS_AUTOTYPER_NOTIFY").unwrap_or_else(|| "notify-send".into());
    #[cfg(not(feature = "test-hooks"))]
    let program = std::ffi::OsString::from("/usr/bin/notify-send");
    if let Ok(mut child) = Command::new(program).args(["-a", "Auto typer", "Auto typer", body]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        // Reap it off the main loop so a slow notification daemon never blocks.
        thread::spawn(move || { let _ = child.wait(); });
    }
}
#[cfg_attr(not(feature = "test-hooks"), allow(unused_variables))]
fn handle(mut stream: UnixStream, store: &mut Store<BootClock>, signal: &OwnedFd) -> io::Result<()> {
    if !peer_ok(&stream) { return Ok(()); }
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut data = Zeroizing::new(Vec::<u8>::with_capacity(proto::MAX_REQUEST + 64));
    Read::by_ref(&mut stream).take((proto::MAX_REQUEST + 1) as u64).read_to_end(&mut data)?;
    match proto::parse(&data) {
        Ok(Request::Capture(bytes)) => { if store.replace(bytes) && !bytes.is_empty() { eprintln!("capture stored"); } }
        Ok(Request::Type) => {
            if store.expire() { eprintln!("capture cleared (expired)"); }
            if let Some(bytes) = store.get() {
                #[cfg(feature = "test-hooks")]
                if let Some(path) = local_test_sink() {
                    let mut sink = FileSink::new(&path)?;
                    let (text, skipped) = crate::normalize::normalize(bytes);
                    if skipped { eprintln!("skipped non-ASCII characters"); }
                    sink::type_text(&mut sink, &text, false, &mut |line| eprintln!("{line}"), Duration::from_millis(350), Duration::from_millis(10), &mut || signal_pending(signal))?;
                    return Ok(());
                }
                if forward_inject(bytes).is_err() {
                    eprintln!("typing unavailable");
                }
            } else { eprintln!("nothing to type"); }
        }
        Ok(Request::Ping) => { stream.write_all(b"PONG")?; }
        Err(()) => { if data.starts_with(b"CAPTURE\n") && data.len() > CAP + 8 { store.clear(); eprintln!("capture dropped (too large)"); } }
    }
    Ok(())
}
pub fn run() -> io::Result<()> {
    // SAFETY: prctl and setrlimit receive documented scalar arguments and a valid rlimit pointer.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 { return Err(io::Error::last_os_error()); }
        let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 { return Err(io::Error::last_os_error()); }
        libc::umask(0o077);
    }
    let signal = signals()?;
    let path = socket_path()?;
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            // SAFETY: getuid has no preconditions.
            if !meta.file_type().is_socket() || meta.uid() != unsafe { libc::getuid() } { return Err(io::Error::new(io::ErrorKind::AlreadyExists, "socket path is not owned socket")); }
            // Refuse to unlink a live daemon's socket.
            if UnixStream::connect(&path).is_ok() { return Err(io::Error::new(io::ErrorKind::AddrInUse, "socket in use")); }
            fs::remove_file(&path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (), Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&path)?; let _guard = SocketGuard(path); listener.set_nonblocking(true)?;
    let mut store = Store::new(BootClock); let mut watcher = Watcher(None); let mut retry = BootClock.now();
    eprintln!("started");
    loop {
        if store.expire() { eprintln!("capture cleared (expired)"); }
        if let Some(child) = &mut watcher.0 { if child.try_wait()?.is_some() { watcher.0 = None; retry = BootClock.now() + Duration::from_secs(2); } }
        if watcher.0.is_none() && BootClock.now() >= retry && env::var_os("WAYLAND_DISPLAY").is_some() {
            let binary = env::var_os("AVALONOS_AUTOTYPER_WL_PASTE").unwrap_or_else(|| "wl-paste".into());
            let me = env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/bin/avalonos-autotyper"));
            match Command::new(binary).args(["--type", "text", "--watch"]).arg(&me).arg("capture").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
                Ok(child) => watcher.0 = Some(child), Err(e) => { eprintln!("error: errno {}", e.raw_os_error().unwrap_or(0)); retry = BootClock.now() + Duration::from_secs(2); }
            }
        }
        let timeout = store.remaining().unwrap_or(Duration::from_secs(1)).min(Duration::from_secs(1));
        let ms = timeout.as_millis().saturating_add(u128::from(timeout.subsec_nanos() % 1_000_000 != 0)).min(i32::MAX as u128) as i32;
        let mut fds = [libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 }, libc::pollfd { fd: signal.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        // SAFETY: fds points to two initialized pollfd entries for live descriptors.
        let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        if result < 0 { let e = io::Error::last_os_error(); if e.kind() == io::ErrorKind::Interrupted { continue; } return Err(e); }
        if fds[1].revents & libc::POLLIN != 0 { break; }
        if fds[0].revents & libc::POLLIN != 0 { match listener.accept() { Ok((stream, _)) => { if let Err(e) = handle(stream, &mut store, &signal) { eprintln!("error: errno {}", e.raw_os_error().unwrap_or(0)); } }, Err(e) if e.kind() == io::ErrorKind::WouldBlock => (), Err(e) => return Err(e) } }
    }
    store.clear(); drop(watcher); drop(listener); thread::yield_now(); Ok(())
}
