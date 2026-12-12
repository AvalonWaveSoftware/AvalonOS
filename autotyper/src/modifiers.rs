//! Physical keyboard state for the root typist (0.3.1).
//!
//! Master Chief: holding Ctrl after Ctrl+1 must never turn typed text into app
//! hotkeys. Before the first key and again before EVERY key press the typist
//! asks the kernel which keys are down on each keyboard (ioctl EVIOCGKEY) and
//! types only while no Ctrl, Shift, Alt or Super key is held. It never read()s
//! input events and never keeps any key state beyond the eight modifier bits and
//! the Caps Lock LED, so no keystrokes are recorded.
//!
//! A keyboard is an evdev node whose EV_KEY bits include KEY_A or a modifier.
//! The typist's own uinput device is skipped (its own Shift presses are not a
//! held modifier). A node that exists but cannot be opened or queried makes the
//! check fail closed (Err): the run is refused or aborted.
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_LEFTMETA: u16 = 125;
pub const KEY_RIGHTMETA: u16 = 126;
pub const MODIFIERS: [u16; 8] = [
    KEY_LEFTCTRL, KEY_RIGHTCTRL, KEY_LEFTSHIFT, KEY_RIGHTSHIFT, KEY_LEFTALT, KEY_RIGHTALT, KEY_LEFTMETA, KEY_RIGHTMETA,
];
const KEY_A: u16 = 30;
const EV_KEY: u64 = 1;
const LED_CAPSL: usize = 1;
const KEY_BYTES: usize = 0x2ff / 8 + 1;
/// Name and ids the typist's own uinput device is created with (uinput.rs).
pub const OWN_NAME: &[u8] = b"AvalonOS auto typer";
pub const OWN_ID: (u16, u16, u16) = (6, 1, 1);

const fn ior(nr: u64, size: usize) -> libc::c_ulong {
    ((2u64 << 30) | ((size as u64) << 16) | ((b'E' as u64) << 8) | nr) as libc::c_ulong
}
const EVIOCGID: libc::c_ulong = ior(0x02, 8);
const EVIOCGNAME: libc::c_ulong = ior(0x06, 256);
const EVIOCGKEY: libc::c_ulong = ior(0x18, KEY_BYTES);
const EVIOCGLED: libc::c_ulong = ior(0x19, 8);
const EVIOCGBIT_KEY: libc::c_ulong = ior(0x20 + EV_KEY, KEY_BYTES);

fn bit(bits: &[u8], n: usize) -> bool {
    bits.get(n / 8).map(|b| b & (1 << (n % 8)) != 0).unwrap_or(false)
}

fn ioctl_buf(f: &File, req: libc::c_ulong, buf: &mut [u8]) -> io::Result<()> {
    // SAFETY: buf is writable for the size encoded in req (all requests above
    // encode a size <= buf.len()); f is an open file descriptor.
    if unsafe { libc::ioctl(f.as_raw_fd(), req, buf.as_mut_ptr()) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// One opened keyboard.
struct Keyboard(File);

impl Keyboard {
    fn held(&self) -> io::Result<bool> {
        let mut keys = [0u8; KEY_BYTES];
        ioctl_buf(&self.0, EVIOCGKEY, &mut keys)?;
        Ok(MODIFIERS.iter().any(|&k| bit(&keys, k as usize)))
    }
    fn caps(&self) -> io::Result<bool> {
        let mut leds = [0u8; 8];
        ioctl_buf(&self.0, EVIOCGLED, &mut leds)?;
        Ok(bit(&leds, LED_CAPSL))
    }
}

/// Opens `path` and returns Some(keyboard), None for a non-keyboard or the
/// typist's own device, or Err (fail closed).
fn open_keyboard(path: &Path) -> io::Result<Option<Keyboard>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_char_device() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "input node is not a character device"));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(path)?;
    let mut bits = [0u8; KEY_BYTES];
    ioctl_buf(&f, EVIOCGBIT_KEY, &mut bits)?;
    if !bit(&bits, KEY_A as usize) && !MODIFIERS.iter().any(|&k| bit(&bits, k as usize)) {
        return Ok(None);
    }
    let mut id = [0u8; 8];
    ioctl_buf(&f, EVIOCGID, &mut id)?;
    let ids = (
        u16::from_ne_bytes([id[0], id[1]]),
        u16::from_ne_bytes([id[2], id[3]]),
        u16::from_ne_bytes([id[4], id[5]]),
    );
    let mut name = [0u8; 256];
    // SAFETY: as ioctl_buf; EVIOCGNAME returns the copied length (or < 0).
    let n = unsafe { libc::ioctl(f.as_raw_fd(), EVIOCGNAME, name.as_mut_ptr()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    if ids == OWN_ID && &name[..len] == OWN_NAME {
        return Ok(None);
    }
    Ok(Some(Keyboard(f)))
}

fn input_dir() -> PathBuf {
    #[cfg(feature = "test-hooks")]
    if let Some(d) = std::env::var_os("AVALONOS_AUTOTYPER_TEST_EVDEV_DIR") {
        return PathBuf::from(d);
    }
    PathBuf::from("/dev/input")
}

/// The keyboards present when the run started.
pub struct Keyboards(Vec<Keyboard>);

impl Keyboards {
    pub fn open() -> io::Result<Self> {
        let dir = input_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self(Vec::new())),
            Err(e) => return Err(e),
        };
        let mut names: Vec<_> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .filter(|n| n.to_str().map(|s| s.starts_with("event")).unwrap_or(false))
            .collect();
        names.sort();
        let mut kbds = Vec::new();
        for name in names {
            match open_keyboard(&dir.join(&name)) {
                Ok(Some(k)) => kbds.push(k),
                Ok(None) => {}
                // Unplugged between readdir and open: not a keyboard any more.
                Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENODEV) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Self(kbds))
    }
}

/// What the run asks before typing and before every key press.
pub trait ModState {
    /// True while any Ctrl/Shift/Alt/Super key is physically held. Err = fail closed.
    fn held(&mut self) -> io::Result<bool>;
    /// Caps Lock on (letters then invert Shift).
    fn caps_lock(&mut self) -> io::Result<bool>;
}

impl ModState for Keyboards {
    fn held(&mut self) -> io::Result<bool> {
        for k in &self.0 {
            match k.held() {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                // A keyboard unplugged mid-run holds nothing.
                Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }
    fn caps_lock(&mut self) -> io::Result<bool> {
        for k in &self.0 {
            match k.caps() {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }
}

/// Test hook: AVALONOS_AUTOTYPER_TEST_MODS names a file of held key codes
/// (re-read at every check; missing or empty = none held) and
/// AVALONOS_AUTOTYPER_TEST_CAPS a file whose content "1" means Caps Lock on.
#[cfg(feature = "test-hooks")]
pub struct FileMods {
    mods: PathBuf,
    caps: Option<PathBuf>,
}

#[cfg(feature = "test-hooks")]
impl ModState for FileMods {
    fn held(&mut self) -> io::Result<bool> {
        let text = match fs::read_to_string(&self.mods) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        Ok(text.split_whitespace().filter_map(|w| w.parse::<u16>().ok()).any(|k| MODIFIERS.contains(&k)))
    }
    fn caps_lock(&mut self) -> io::Result<bool> {
        Ok(self.caps.as_ref().and_then(|p| fs::read_to_string(p).ok()).map(|t| t.trim() == "1").unwrap_or(false))
    }
}

/// Production: real evdev. Hooks builds: the file hooks when set.
pub fn open() -> io::Result<Box<dyn ModState>> {
    #[cfg(feature = "test-hooks")]
    if let Some(mods) = std::env::var_os("AVALONOS_AUTOTYPER_TEST_MODS") {
        let caps = std::env::var_os("AVALONOS_AUTOTYPER_TEST_CAPS").map(PathBuf::from);
        return Ok(Box::new(FileMods { mods: mods.into(), caps }));
    }
    #[cfg(feature = "test-hooks")]
    if let Some(caps) = std::env::var_os("AVALONOS_AUTOTYPER_TEST_CAPS") {
        // Caps hook without a mods hook: real modifier state, fake caps.
        struct Mixed(Keyboards, PathBuf);
        impl ModState for Mixed {
            fn held(&mut self) -> io::Result<bool> { self.0.held() }
            fn caps_lock(&mut self) -> io::Result<bool> {
                Ok(fs::read_to_string(&self.1).map(|t| t.trim() == "1").unwrap_or(false))
            }
        }
        return Ok(Box::new(Mixed(Keyboards::open()?, caps.into())));
    }
    Ok(Box::new(Keyboards::open()?))
}

/// How long the run waits for the user to let go of the modifiers.
pub fn wait_limit() -> std::time::Duration {
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = std::env::var("AVALONOS_AUTOTYPER_TEST_MOD_WAIT_MS").ok().and_then(|v| v.parse::<u64>().ok()) {
        return std::time::Duration::from_millis(ms.min(30_000));
    }
    MOD_WAIT
}
pub const MOD_WAIT: std::time::Duration = std::time::Duration::from_secs(4);
pub const MOD_POLL: std::time::Duration = std::time::Duration::from_millis(20);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ioctl_numbers_match_linux_headers() {
        // From <linux/input.h> on x86_64/aarch64 (asm-generic ioctl layout).
        assert_eq!(EVIOCGID, 0x8008_4502);
        assert_eq!(EVIOCGNAME, 0x8100_4506);
        assert_eq!(EVIOCGKEY, 0x8060_4518);
        assert_eq!(EVIOCGLED, 0x8008_4519);
        assert_eq!(EVIOCGBIT_KEY, 0x8060_4521);
    }
    #[test]
    fn bits() {
        let mut b = [0u8; KEY_BYTES];
        b[(KEY_RIGHTMETA / 8) as usize] |= 1 << (KEY_RIGHTMETA % 8);
        assert!(bit(&b, KEY_RIGHTMETA as usize));
        assert!(!bit(&b, KEY_LEFTMETA as usize));
        assert!(!bit(&b, 10_000));
    }
    #[test]
    fn missing_dir_means_no_keyboards() {
        // Production path never sees this; documents the "no keyboard" rule.
        let k = Keyboards(Vec::new());
        let mut k: Box<dyn ModState> = Box::new(k);
        assert!(!k.held().unwrap());
        assert!(!k.caps_lock().unwrap());
    }
    #[test]
    fn non_char_node_fails_closed() {
        let d = std::env::temp_dir().join(format!("aos-mods-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        let p = d.join("event99");
        fs::write(&p, b"x").unwrap();
        assert!(open_keyboard(&p).is_err());
        let _ = fs::remove_dir_all(&d);
    }
}
