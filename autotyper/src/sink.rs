use std::{io, thread, time::Duration};
#[cfg(feature = "test-hooks")]
use std::{fs::{File, OpenOptions}, io::Write};
use crate::{keymap, uinput::Device};
pub trait KeySink { fn event(&mut self, key: u16, pressed: bool) -> io::Result<()>; }
pub struct UinputSink(pub Device);
impl KeySink for UinputSink { fn event(&mut self, key: u16, pressed: bool) -> io::Result<()> { self.0.event(key, pressed) } }
#[cfg(feature = "test-hooks")]
pub struct FileSink(File);
#[cfg(feature = "test-hooks")]
impl FileSink { pub fn new(path: &std::ffi::OsStr) -> io::Result<Self> { Ok(Self(OpenOptions::new().create(true).append(true).open(path)?)) } }
#[cfg(feature = "test-hooks")]
impl KeySink for FileSink { fn event(&mut self, key: u16, pressed: bool) -> io::Result<()> { writeln!(self.0, "{} {}", if pressed { "press" } else { "release" }, key) } }
/// Production timing (0.3.1): 350 ms before the first key; every key event
/// (each followed by EV_SYN/SYN_REPORT in the uinput sink) is followed by a
/// 10 ms pause, so a key is held 10 ms and the next press comes 10 ms after
/// the release. Shift is pressed 10 ms before the shifted key.
pub const INITIAL_DELAY: Duration = Duration::from_millis(350);
pub const KEY_DELAY: Duration = Duration::from_millis(10);
/// `bytes` must already be normalized (normalize.rs): ASCII only. `caps_lock`
/// inverts Shift for letters so the typed text stays exact with Caps Lock on.
pub fn type_text(sink: &mut dyn KeySink, bytes: &[u8], caps_lock: bool, log: &mut dyn FnMut(&str), delay: Duration, key_delay: Duration, abort: &mut dyn FnMut() -> bool) -> io::Result<bool> {
    thread::sleep(delay);
    let mut skipped = false;
    // M-3 / 0.3.1: `abort` runs immediately before EVERY key press (the Shift
    // press too), never only after a key. A release of a key that is already
    // down is always sent so nothing stays stuck; a release types nothing.
    for &b in bytes {
        if b == b'\r' { continue; }
        if let Some((key, mut shift)) = keymap::map(b) {
            if caps_lock && b.is_ascii_alphabetic() { shift = !shift; }
            if abort() { log("typing interrupted"); return Ok(false); }
            if shift {
                emit(sink, keymap::KEY_LEFTSHIFT, true, key_delay)?;
                if abort() { emit(sink, keymap::KEY_LEFTSHIFT, false, Duration::ZERO)?; log("typing interrupted"); return Ok(false); }
            }
            emit(sink, key, true, key_delay)?; emit(sink, key, false, key_delay)?;
            if shift { emit(sink, keymap::KEY_LEFTSHIFT, false, key_delay)?; }
        } else { skipped = true; }
    }
    if skipped { log("skipped non-ASCII characters"); }
    log("typed"); Ok(true)
}
fn emit(sink: &mut dyn KeySink, key: u16, pressed: bool, key_delay: Duration) -> io::Result<()> { sink.event(key, pressed)?; thread::sleep(key_delay); Ok(()) }
#[cfg(test)] mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};
    struct Null; impl KeySink for Null { fn event(&mut self, _: u16, _: bool) -> io::Result<()> { Ok(()) } }
    struct Rec(Rc<RefCell<Vec<(u16, bool)>>>);
    impl KeySink for Rec { fn event(&mut self, key: u16, pressed: bool) -> io::Result<()> { self.0.borrow_mut().push((key, pressed)); Ok(()) } }
    /// M-3 regression: the VT switches (or the session goes away) after N
    /// presses. The check runs before every press, so not one press follows
    /// the switch, and every pressed key is released.
    #[test] fn no_press_after_switch_and_no_stuck_key() {
        for switch_after in 0..12usize {
            let ev = Rc::new(RefCell::new(Vec::new()));
            let mut sink = Rec(ev.clone());
            let seen = ev.clone();
            let mut switched_at: Option<usize> = None;
            // "Hello, World!" mixes shifted and plain keys.
            type_text(&mut sink, b"Hello, World! AbC", false, &mut |_| {}, Duration::ZERO, Duration::ZERO, &mut || {
                let presses = seen.borrow().iter().filter(|e| e.1).count();
                if presses >= switch_after && switched_at.is_none() { switched_at = Some(seen.borrow().len()); }
                switched_at.is_some()
            }).unwrap();
            let ev = ev.borrow();
            let at = switched_at.expect("switch happened");
            assert!(ev[at..].iter().all(|e| !e.1), "press after switch (switch_after={switch_after}): {:?}", &ev[at..]);
            let mut down = std::collections::HashMap::new();
            for &(k, p) in ev.iter() { *down.entry(k).or_insert(0i32) += if p { 1 } else { -1 }; }
            assert!(down.values().all(|&v| v == 0), "stuck key (switch_after={switch_after}): {down:?}");
        }
    }
    /// The check runs between the Shift press and the shifted key's press.
    #[test] fn check_between_shift_and_key() {
        let ev = Rc::new(RefCell::new(Vec::new()));
        let mut sink = Rec(ev.clone());
        let mut calls = 0;
        type_text(&mut sink, b"A", false, &mut |_| {}, Duration::ZERO, Duration::ZERO, &mut || { calls += 1; calls == 2 }).unwrap();
        assert_eq!(*ev.borrow(), vec![(keymap::KEY_LEFTSHIFT, true), (keymap::KEY_LEFTSHIFT, false)]);
    }
    #[test] fn never_logs_capture() {
        let canary = format!("fake-canary-{}", std::process::id()); let mut lines = Vec::new();
        let mut bytes = canary.as_bytes().to_vec(); bytes.extend_from_slice("é".as_bytes());
        type_text(&mut Null, &bytes, false, &mut |s| lines.push(s.to_owned()), Duration::ZERO, Duration::ZERO, &mut || false).unwrap();
        assert!(lines.iter().all(|line| !line.contains(&canary))); assert!(lines.iter().any(|line| line == "skipped non-ASCII characters"));
    }
    #[test] fn caps_lock_inverts_letters_only() {
        let ev = Rc::new(RefCell::new(Vec::new()));
        type_text(&mut Rec(ev.clone()), b"aB1!", true, &mut |_| {}, Duration::ZERO, Duration::ZERO, &mut || false).unwrap();
        let s = keymap::KEY_LEFTSHIFT;
        assert_eq!(*ev.borrow(), vec![(s,true),(30,true),(30,false),(s,false),(48,true),(48,false),(2,true),(2,false),(s,true),(2,true),(2,false),(s,false)]);
    }
    #[test] fn returns_false_when_aborted() {
        assert!(!type_text(&mut Null, b"ab", false, &mut |_| {}, Duration::ZERO, Duration::ZERO, &mut || true).unwrap());
        assert!(type_text(&mut Null, b"ab", false, &mut |_| {}, Duration::ZERO, Duration::ZERO, &mut || false).unwrap());
    }
}
