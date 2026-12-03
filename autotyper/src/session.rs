//! Session authorization for the root typist.
//!
//! Production asks logind (libsystemd, loaded with dlopen) which session is the
//! peer user's display session. A request is allowed only while that session is
//! on seat0, active, not locked, class "user" and type wayland or x11, and is
//! owned by the peer uid. Root is never allowed as a peer.
//!
//! The authorization is by UID, not by the peer's pid: the client is the user
//! daemon, which runs inside user@UID.service and therefore is not in any
//! logind session scope (sd_pid_get_session() returns no session for it). A
//! peer that IS inside a different session scope (for example an ssh login
//! shell of the same user) is refused (see `Checker::peer_in_other_session`).
//! Consequence, documented in Auto-typer.md: another process of the same uid
//! that is not in a session scope (a background or linger job) can type into
//! that uid's own active, unlocked display session, which is the trust boundary
//! the old user-side daemon had.
//!
//! M-3: logind notices a VT switch a little after the kernel performs it, so
//! before every key press the typist also compares the kernel's active VT
//! (/sys/class/tty/tty0/active) with the display session's VTNr. A session
//! without a VT, an unreadable file or a mismatch stops the run.
//!
//! P-L32: libsystemd is loaded once per process; the cheap file-based logind
//! checks run first and the system bus (LockedHint) is used only when they pass.
//!
//! Test hooks (a fake session file) exist only in a binary built with the
//! `test-hooks` cargo feature; the release binary does not contain them.

#[cfg(feature = "test-hooks")]
use std::{env, path::PathBuf};
use std::{fs, io};

/// Kernel file naming the foreground VT ("tty2").
pub const ACTIVE_VT_FILE: &str = "/sys/class/tty/tty0/active";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionState {
    pub active: bool,
    pub locked: bool,
    pub class: String,
    pub typ: String,
    pub seat: String,
    pub uid: u32,
    pub id: String,
    /// logind VTNr of the session (None: no VT).
    pub vt: Option<u32>,
}

impl SessionState {
    /// `expected_id`: when given, the session must still be that session.
    pub fn allowed(&self, peer_uid: u32, expected_id: Option<&str>) -> bool {
        peer_uid != 0
            && self.uid != 0
            && self.active
            && !self.locked
            && self.class == "user"
            && (self.typ == "wayland" || self.typ == "x11")
            && self.seat == "seat0"
            && self.uid == peer_uid
            && !self.id.is_empty()
            && expected_id.map(|id| id == self.id).unwrap_or(true)
    }
}

#[cfg(feature = "test-hooks")]
pub fn hooks_enabled() -> bool {
    env::var("AVALONOS_AUTOTYPER_TEST_HOOKS").as_deref() == Ok("1")
}
#[cfg(not(feature = "test-hooks"))]
pub const fn hooks_enabled() -> bool {
    false
}

/// Test-only: type into this file instead of /dev/uinput. Unlike the session and
/// peer hooks it does NOT need TEST_HOOKS=1, so the real-logind gate can run the
/// real authorization path with a sink that works in a container without uinput.
#[cfg(feature = "test-hooks")]
pub fn test_sink() -> Option<std::ffi::OsString> {
    env::var_os("AVALONOS_AUTOTYPER_TEST_SINK")
}
#[cfg(not(feature = "test-hooks"))]
pub const fn test_sink() -> Option<std::ffi::OsString> {
    None
}

/// Test-only: file that replaces /sys/class/tty/tty0/active (re-read at every
/// check). Like the sink hook it does not need TEST_HOOKS=1.
#[cfg(feature = "test-hooks")]
pub fn test_active_vt() -> Option<std::ffi::OsString> {
    env::var_os("AVALONOS_AUTOTYPER_TEST_ACTIVE_VT")
}
#[cfg(not(feature = "test-hooks"))]
pub const fn test_active_vt() -> Option<std::ffi::OsString> {
    None
}

/// True when the kernel's foreground VT is the session's VT.
fn vt_matches(file: &std::ffi::OsStr, vt: Option<u32>) -> bool {
    match vt {
        Some(n) if n > 0 => match fs::read_to_string(file) {
            Ok(text) => text.trim() == format!("tty{n}"),
            Err(_) => false,
        },
        _ => false,
    }
}

/// uid owning the active session of seat0, if any. Cheap (one state file);
/// used by the accept loop to keep slots for the seat user (P-L32).
pub fn seat0_active_uid() -> Option<u32> {
    #[cfg(feature = "test-hooks")]
    if hooks_enabled() {
        if let Some(path) = env::var_os("AVALONOS_AUTOTYPER_TEST_SESSION") {
            let s = parse(&fs::read_to_string(path).ok()?).ok()?;
            return (s.active && s.seat == "seat0").then_some(s.uid);
        }
    }
    logind::seat0_active_uid()
}

#[cfg(feature = "test-hooks")]
pub fn test_peer_uid() -> Option<u32> {
    if !hooks_enabled() {
        return None;
    }
    env::var("AVALONOS_AUTOTYPER_TEST_PEER_UID").ok().and_then(|v| v.parse().ok())
}
#[cfg(not(feature = "test-hooks"))]
pub const fn test_peer_uid() -> Option<u32> {
    None
}

#[cfg(any(test, feature = "test-hooks"))]
pub fn parse(text: &str) -> io::Result<SessionState> {
    let (mut active, mut locked, mut class, mut typ, mut seat, mut uid, mut id) =
        (None, None, None, None, None, None, None);
    let mut vt = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        match k {
            "active" => active = Some(v == "1" || v == "true"),
            "locked" => locked = Some(v == "1" || v == "true"),
            "class" => class = Some(v.to_string()),
            "type" => typ = Some(v.to_string()),
            "seat" => seat = Some(v.to_string()),
            "uid" => uid = v.parse().ok(),
            "id" => id = Some(v.to_string()),
            "vt" => vt = v.parse().ok(),
            _ => {}
        }
    }
    match (active, locked, class, typ, seat, uid, id) {
        (Some(active), Some(locked), Some(class), Some(typ), Some(seat), Some(uid), Some(id)) => {
            Ok(SessionState { active, locked, class, typ, seat, uid, id, vt })
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "incomplete session state")),
    }
}

/// One checker per connection worker. Re-usable for every per-key re-check.
pub enum Checker {
    #[cfg(feature = "test-hooks")]
    Hook(PathBuf),
    Real(logind::Logind),
}

impl Checker {
    pub fn new() -> io::Result<Self> {
        #[cfg(feature = "test-hooks")]
        if hooks_enabled() {
            if let Some(path) = env::var_os("AVALONOS_AUTOTYPER_TEST_SESSION") {
                return Ok(Checker::Hook(PathBuf::from(path)));
            }
        }
        Ok(Checker::Real(logind::Logind::open()?))
    }

    /// Display session of `uid` (logind `Display`), with its full state.
    pub fn state(&mut self, uid: u32) -> io::Result<SessionState> {
        match self {
            #[cfg(feature = "test-hooks")]
            Checker::Hook(path) => parse(&fs::read_to_string(path)?),
            Checker::Real(l) => l.display_state(uid),
        }
    }

    /// M-3: the kernel's active VT is the session's VT. Checked right before
    /// every key press, after the logind state, because the kernel changes the
    /// VT before logind reports it. Hook sessions without `vt=` and without the
    /// active-VT hook skip it (older hook gates).
    pub fn on_session_vt(&self, s: &SessionState) -> bool {
        let hook_file = test_active_vt();
        match self {
            #[cfg(feature = "test-hooks")]
            Checker::Hook(_) => match hook_file {
                None if s.vt.is_none() => true,
                None => vt_matches(std::ffi::OsStr::new(ACTIVE_VT_FILE), s.vt),
                Some(f) => vt_matches(&f, s.vt),
            },
            Checker::Real(_) => match hook_file {
                Some(f) => vt_matches(&f, s.vt),
                None => vt_matches(std::ffi::OsStr::new(ACTIVE_VT_FILE), s.vt),
            },
        }
    }

    /// True when the peer process is inside a logind session scope that is not
    /// `display_id` (or when that cannot be determined for a live peer).
    pub fn peer_in_other_session(&mut self, peer_pid: i32, display_id: &str) -> bool {
        match self {
            #[cfg(feature = "test-hooks")]
            Checker::Hook(_) => false,
            Checker::Real(l) => l.peer_in_other_session(peer_pid, display_id),
        }
    }
}

#[cfg(target_os = "linux")]
pub mod logind {
    use super::SessionState;
    use std::{
        ffi::{CStr, CString},
        io,
        os::raw::{c_char, c_int, c_uint, c_void},
        ptr,
        sync::OnceLock,
    };

    const RTLD_LAZY: c_int = 0x00001;
    const ENODATA: c_int = 61;
    const ENXIO: c_int = 6;

    // Signatures from sd-login.h / sd-bus.h (systemd 259):
    //   int sd_pid_get_session(pid_t pid, char **session);
    //   int sd_uid_get_display(uid_t uid, char **session);
    //   int sd_session_is_active(const char *session);
    //   int sd_session_get_uid(const char *session, uid_t *uid);
    //   int sd_session_get_{seat,class,type}(const char *session, char **out);
    //   int sd_bus_path_encode(const char *prefix, const char *external_id, char **ret_path);
    //   int sd_session_get_vt(const char *session, unsigned *vtnr);
    //   int sd_seat_get_active(const char *seat, char **session, uid_t *uid);
    type SdPidGetSession = unsafe extern "C" fn(libc::pid_t, *mut *mut c_char) -> c_int;
    type SdUidGetDisplay = unsafe extern "C" fn(libc::uid_t, *mut *mut c_char) -> c_int;
    type SdSessionIsActive = unsafe extern "C" fn(*const c_char) -> c_int;
    type SdSessionGetUid = unsafe extern "C" fn(*const c_char, *mut libc::uid_t) -> c_int;
    type SdSessionGetStr = unsafe extern "C" fn(*const c_char, *mut *mut c_char) -> c_int;
    type SdSessionGetVt = unsafe extern "C" fn(*const c_char, *mut c_uint) -> c_int;
    type SdSeatGetActive = unsafe extern "C" fn(*const c_char, *mut *mut c_char, *mut libc::uid_t) -> c_int;
    type SdBusOpenSystem = unsafe extern "C" fn(*mut *mut c_void) -> c_int;
    type SdBusUnref = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type SdBusSetTimeout = unsafe extern "C" fn(*mut c_void, u64) -> c_int;
    type SdBusPathEncode = unsafe extern "C" fn(*const c_char, *const c_char, *mut *mut c_char) -> c_int;
    type SdBusGetPropertyTrivial = unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *const c_char,
        *const c_char,
        *const c_char,
        *mut c_void,
        c_char,
        *mut c_void,
    ) -> c_int;

    unsafe fn sym<T>(lib: *mut c_void, name: &[u8]) -> io::Result<T> {
        debug_assert_eq!(name.last(), Some(&0));
        libc::dlerror();
        let p = libc::dlsym(lib, name.as_ptr() as *const c_char);
        if p.is_null() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "logind symbol missing"));
        }
        Ok(std::mem::transmute_copy(&p))
    }

    /// Copies and frees a string that libsystemd allocated with malloc.
    fn take_cstr(p: *mut c_char) -> String {
        if p.is_null() {
            return String::new();
        }
        // SAFETY: libsystemd returned a NUL-terminated malloc'd string; we copy then free it.
        unsafe {
            let s = CStr::from_ptr(p).to_string_lossy().into_owned();
            libc::free(p as *mut c_void);
            s
        }
    }

    /// libsystemd entry points, resolved once per process (P-L32). The library
    /// stays loaded for the life of the process.
    #[derive(Clone, Copy)]
    struct Syms {
        pid_get_session: SdPidGetSession,
        uid_get_display: SdUidGetDisplay,
        is_active: SdSessionIsActive,
        get_uid: SdSessionGetUid,
        get_class: SdSessionGetStr,
        get_type: SdSessionGetStr,
        get_seat: SdSessionGetStr,
        get_vt: SdSessionGetVt,
        seat_get_active: SdSeatGetActive,
        bus_open: SdBusOpenSystem,
        bus_unref: SdBusUnref,
        bus_timeout: Option<SdBusSetTimeout>,
        path_encode: SdBusPathEncode,
        get_prop: SdBusGetPropertyTrivial,
    }

    static SYMS: OnceLock<Option<Syms>> = OnceLock::new();

    fn syms() -> io::Result<Syms> {
        SYMS.get_or_init(|| {
            // SAFETY: dlopen of the soname is the documented way to load libsystemd.
            let lib = unsafe { libc::dlopen(b"libsystemd.so.0\0".as_ptr() as *const c_char, RTLD_LAZY) };
            if lib.is_null() {
                return None;
            }
            // SAFETY: each symbol is declared with the prototype from the systemd headers.
            let r = unsafe {
                (|| -> io::Result<Syms> {
                    Ok(Syms {
                        pid_get_session: sym(lib, b"sd_pid_get_session\0")?,
                        uid_get_display: sym(lib, b"sd_uid_get_display\0")?,
                        is_active: sym(lib, b"sd_session_is_active\0")?,
                        get_uid: sym(lib, b"sd_session_get_uid\0")?,
                        get_class: sym(lib, b"sd_session_get_class\0")?,
                        get_type: sym(lib, b"sd_session_get_type\0")?,
                        get_seat: sym(lib, b"sd_session_get_seat\0")?,
                        get_vt: sym(lib, b"sd_session_get_vt\0")?,
                        seat_get_active: sym(lib, b"sd_seat_get_active\0")?,
                        bus_open: sym(lib, b"sd_bus_open_system\0")?,
                        bus_unref: sym(lib, b"sd_bus_unref\0")?,
                        bus_timeout: sym(lib, b"sd_bus_set_method_call_timeout\0").ok(),
                        path_encode: sym(lib, b"sd_bus_path_encode\0")?,
                        get_prop: sym(lib, b"sd_bus_get_property_trivial\0")?,
                    })
                })()
            };
            match r {
                Ok(s) => Some(s),
                Err(_) => {
                    // SAFETY: lib came from dlopen above and no symbol of it is kept.
                    unsafe { libc::dlclose(lib) };
                    None
                }
            }
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "libsystemd unavailable"))
    }

    /// uid of the active session on seat0 (one state-file read).
    pub fn seat0_active_uid() -> Option<u32> {
        let s = syms().ok()?;
        let mut uid: libc::uid_t = u32::MAX;
        // SAFETY: the seat name is NUL-terminated; session may be NULL; uid is a valid out pointer.
        let r = unsafe { (s.seat_get_active)(b"seat0\0".as_ptr() as *const c_char, ptr::null_mut(), &mut uid) };
        (r >= 0 && uid != u32::MAX).then_some(uid)
    }

    pub struct Logind {
        pid_get_session: SdPidGetSession,
        uid_get_display: SdUidGetDisplay,
        is_active: SdSessionIsActive,
        get_uid: SdSessionGetUid,
        get_class: SdSessionGetStr,
        get_type: SdSessionGetStr,
        get_seat: SdSessionGetStr,
        get_vt: SdSessionGetVt,
        bus_unref: SdBusUnref,
        bus_open: SdBusOpenSystem,
        bus_timeout: Option<SdBusSetTimeout>,
        path_encode: SdBusPathEncode,
        get_prop: SdBusGetPropertyTrivial,
        bus: *mut c_void,
    }

    impl Drop for Logind {
        fn drop(&mut self) {
            if !self.bus.is_null() {
                // SAFETY: bus came from sd_bus_open_system in this object.
                unsafe { (self.bus_unref)(self.bus) };
            }
        }
    }

    impl Logind {
        pub fn open() -> io::Result<Self> {
            let s = syms()?;
            Ok(Self {
                pid_get_session: s.pid_get_session,
                uid_get_display: s.uid_get_display,
                is_active: s.is_active,
                get_uid: s.get_uid,
                get_class: s.get_class,
                get_type: s.get_type,
                get_seat: s.get_seat,
                get_vt: s.get_vt,
                bus_unref: s.bus_unref,
                bus_open: s.bus_open,
                bus_timeout: s.bus_timeout,
                path_encode: s.path_encode,
                get_prop: s.get_prop,
                bus: ptr::null_mut(),
            })
        }

        fn string_of(&self, f: SdSessionGetStr, id: &CStr) -> String {
            let mut out: *mut c_char = ptr::null_mut();
            // SAFETY: id is NUL-terminated; out receives a malloc'd string on success.
            let r = unsafe { f(id.as_ptr(), &mut out) };
            if r < 0 {
                return String::new();
            }
            take_cstr(out)
        }

        pub fn display_state(&mut self, uid: u32) -> io::Result<SessionState> {
            let mut sp: *mut c_char = ptr::null_mut();
            // SAFETY: sp receives a malloc'd session id on success.
            let r = unsafe { (self.uid_get_display)(uid, &mut sp) };
            if r < 0 {
                return Err(io::Error::from_raw_os_error(-r));
            }
            let id = take_cstr(sp);
            if id.is_empty() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no display session"));
            }
            let id_c = CString::new(id.as_str())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "session id"))?;
            // SAFETY: id_c is NUL-terminated.
            let active = unsafe { (self.is_active)(id_c.as_ptr()) } > 0;
            let mut owner: libc::uid_t = u32::MAX;
            // SAFETY: owner is a valid out parameter.
            let r = unsafe { (self.get_uid)(id_c.as_ptr(), &mut owner) };
            if r < 0 {
                return Err(io::Error::from_raw_os_error(-r));
            }
            let class = self.string_of(self.get_class, &id_c);
            let typ = self.string_of(self.get_type, &id_c);
            let seat = self.string_of(self.get_seat, &id_c);
            let mut vtnr: c_uint = 0;
            // SAFETY: id_c is NUL-terminated; vtnr is a valid out parameter.
            let vt = (unsafe { (self.get_vt)(id_c.as_ptr(), &mut vtnr) } >= 0 && vtnr > 0).then_some(vtnr);
            // P-L32: only a session that passes the file-based checks costs a
            // system-bus call; any other state is reported as locked.
            let file_ok = active
                && owner == uid
                && owner != 0
                && class == "user"
                && (typ == "wayland" || typ == "x11")
                && seat == "seat0";
            // An error reading the hint counts as locked (fail closed).
            let locked = if file_ok { self.locked_hint(&id).unwrap_or(true) } else { true };
            Ok(SessionState { active, locked, class, typ, seat, uid: owner, id, vt })
        }

        pub fn peer_in_other_session(&mut self, peer_pid: i32, display_id: &str) -> bool {
            let mut sp: *mut c_char = ptr::null_mut();
            // SAFETY: sp receives a malloc'd session id on success.
            let r = unsafe { (self.pid_get_session)(peer_pid, &mut sp) };
            if r == -ENODATA || r == -ENXIO {
                return false; // the peer is not in any session scope (user manager, services)
            }
            if r < 0 {
                return true; // cannot tell for a live peer: refuse
            }
            take_cstr(sp) != display_id
        }

        fn ensure_bus(&mut self) -> io::Result<()> {
            if !self.bus.is_null() {
                return Ok(());
            }
            let mut bus: *mut c_void = ptr::null_mut();
            // SAFETY: bus receives a new reference on success.
            let r = unsafe { (self.bus_open)(&mut bus) };
            if r < 0 || bus.is_null() {
                return Err(io::Error::new(io::ErrorKind::Other, "system bus"));
            }
            if let Some(set) = self.bus_timeout {
                // SAFETY: bus is a live sd_bus; 1.5 s keeps a stuck logind from stalling a run.
                unsafe { set(bus, 1_500_000) };
            }
            self.bus = bus;
            Ok(())
        }

        fn locked_hint(&mut self, id: &str) -> io::Result<bool> {
            self.ensure_bus()?;
            let id_c = CString::new(id).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "session id"))?;
            let mut path: *mut c_char = ptr::null_mut();
            // SAFETY: prefix and id are NUL-terminated; path receives a malloc'd string iff r >= 0.
            let r = unsafe {
                (self.path_encode)(
                    b"/org/freedesktop/login1/session\0".as_ptr() as *const c_char,
                    id_c.as_ptr(),
                    &mut path,
                )
            };
            if r < 0 || path.is_null() {
                return Err(io::Error::new(io::ErrorKind::Other, "session path"));
            }
            let mut locked: c_int = 1;
            // SAFETY: bus is live, path is NUL-terminated, 'b' stores a C int bool in `locked`.
            let rc = unsafe {
                (self.get_prop)(
                    self.bus,
                    b"org.freedesktop.login1\0".as_ptr() as *const c_char,
                    path,
                    b"org.freedesktop.login1.Session\0".as_ptr() as *const c_char,
                    b"LockedHint\0".as_ptr() as *const c_char,
                    ptr::null_mut(),
                    b'b' as c_char,
                    &mut locked as *mut c_int as *mut c_void,
                )
            };
            // SAFETY: path was malloc'd by sd_bus_path_encode.
            unsafe { libc::free(path as *mut c_void) };
            if rc < 0 {
                // Drop the connection so the next check reconnects.
                // SAFETY: bus is the live reference owned by this object.
                unsafe { (self.bus_unref)(self.bus) };
                self.bus = ptr::null_mut();
                return Err(io::Error::new(io::ErrorKind::Other, "LockedHint"));
            }
            Ok(locked != 0)
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub mod logind {
    use super::SessionState;
    use std::io;
    pub struct Logind;
    impl Logind {
        pub fn open() -> io::Result<Self> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "logind requires Linux"))
        }
        pub fn display_state(&mut self, _: u32) -> io::Result<SessionState> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "logind requires Linux"))
        }
        pub fn peer_in_other_session(&mut self, _: i32, _: &str) -> bool {
            true
        }
    }
    pub fn seat0_active_uid() -> Option<u32> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> SessionState {
        SessionState {
            active: true,
            locked: false,
            class: "user".into(),
            typ: "wayland".into(),
            seat: "seat0".into(),
            uid: 1000,
            id: "s1".into(),
            vt: Some(1),
        }
    }

    #[test]
    fn parse_and_allow() {
        let text = "active=1\nlocked=0\nclass=user\ntype=wayland\nseat=seat0\nuid=1000\nid=s1\n";
        let s = parse(text).unwrap();
        assert!(s.allowed(1000, Some("s1")));
        assert!(!s.allowed(1001, Some("s1")));
        assert!(!s.allowed(1000, Some("other")));
    }

    #[test]
    fn refusals() {
        let mut s = base();
        assert!(s.allowed(1000, None));
        s.typ = "x11".into();
        assert!(s.allowed(1000, None));
        for mutate in [
            |s: &mut SessionState| s.active = false,
            |s: &mut SessionState| s.locked = true,
            |s: &mut SessionState| s.class = "greeter".into(),
            |s: &mut SessionState| s.typ = "tty".into(),
            |s: &mut SessionState| s.typ = "unspecified".into(),
            |s: &mut SessionState| s.seat = "seat1".into(),
            |s: &mut SessionState| s.seat = String::new(),
            |s: &mut SessionState| s.id = String::new(),
        ] {
            let mut t = base();
            mutate(&mut t);
            assert!(!t.allowed(1000, None));
        }
    }

    #[test]
    fn vt_must_match_the_session() {
        let dir = std::env::temp_dir().join(format!("avt-vt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("active");
        std::fs::write(&f, "tty1\n").unwrap();
        assert!(vt_matches(f.as_os_str(), Some(1)));
        assert!(!vt_matches(f.as_os_str(), Some(2)));
        assert!(!vt_matches(f.as_os_str(), None), "a session without a VT fails closed");
        assert!(!vt_matches(f.as_os_str(), Some(0)));
        std::fs::write(&f, "tty2\n").unwrap();
        assert!(!vt_matches(f.as_os_str(), Some(1)), "switch to VT2 stops VT1 typing");
        std::fs::write(&f, "tty12\n").unwrap();
        assert!(!vt_matches(f.as_os_str(), Some(1)), "no prefix match");
        assert!(!vt_matches(dir.join("missing").as_os_str(), Some(1)), "unreadable fails closed");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parse_reads_vt() {
        let text = "active=1\nlocked=0\nclass=user\ntype=wayland\nseat=seat0\nuid=1000\nid=s1\nvt=2\n";
        assert_eq!(parse(text).unwrap().vt, Some(2));
        assert_eq!(parse(&text.replace("vt=2\n", "")).unwrap().vt, None);
    }

    #[test]
    fn root_is_never_allowed() {
        let mut s = base();
        s.uid = 0;
        assert!(!s.allowed(0, None));
        assert!(!s.allowed(1000, None));
        assert!(!base().allowed(0, None));
    }
}
