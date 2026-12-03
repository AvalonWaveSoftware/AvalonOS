use std::{fs::{File, OpenOptions}, io::{self, Write}, mem, os::fd::AsRawFd, thread, time::Duration};
use crate::keymap;
const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const BUS_VIRTUAL: u16 = 6;
const fn ioc(dir: u64, ty: u64, nr: u64, size: u64) -> libc::c_ulong { ((dir << 30) | (size << 16) | (ty << 8) | nr) as libc::c_ulong }
const fn io(nr: u64) -> libc::c_ulong { ioc(0, b'U' as u64, nr, 0) }
const fn iow(nr: u64, size: usize) -> libc::c_ulong { ioc(1, b'U' as u64, nr, size as u64) }
const UI_SET_EVBIT: libc::c_ulong = iow(100, mem::size_of::<libc::c_int>());
const UI_SET_KEYBIT: libc::c_ulong = iow(101, mem::size_of::<libc::c_int>());
const UI_DEV_CREATE: libc::c_ulong = io(1);
const UI_DEV_DESTROY: libc::c_ulong = io(2);
#[repr(C)] struct InputId { bustype: u16, vendor: u16, product: u16, version: u16 }
#[repr(C)] struct UinputSetup { id: InputId, name: [u8; 80], ff_effects_max: u32 }
#[repr(C)] struct InputEvent { time: libc::timeval, kind: u16, code: u16, value: i32 }
const UI_DEV_SETUP: libc::c_ulong = iow(3, mem::size_of::<UinputSetup>());
pub struct Device(File);
impl Device {
    pub fn new() -> io::Result<Self> {
        let file = OpenOptions::new().write(true).open("/dev/uinput")?;
        let fd = file.as_raw_fd();
        for ev in [EV_SYN, EV_KEY] { ioctl_value(fd, UI_SET_EVBIT, ev as libc::c_int)?; }
        for key in keymap::keys() { ioctl_value(fd, UI_SET_KEYBIT, key as libc::c_int)?; }
        let mut setup = UinputSetup { id: InputId { bustype: BUS_VIRTUAL, vendor: 1, product: 1, version: 1 }, name: [0; 80], ff_effects_max: 0 };
        let name = crate::modifiers::OWN_NAME; setup.name[..name.len()].copy_from_slice(name);
        // SAFETY: fd is an open uinput device and setup points to the correctly laid out live structure.
        if unsafe { libc::ioctl(fd, UI_DEV_SETUP, &setup) } < 0 { return Err(io::Error::last_os_error()); }
        // SAFETY: UI_DEV_CREATE takes no argument and fd is an open configured uinput device.
        if unsafe { libc::ioctl(fd, UI_DEV_CREATE) } < 0 { return Err(io::Error::last_os_error()); }
        // 0.3.1: created once per service; give udev and the compositor time to
        // add it before the first key (was 200 ms per run).
        thread::sleep(Duration::from_millis(500)); Ok(Self(file))
    }
    pub fn event(&mut self, key: u16, pressed: bool) -> io::Result<()> {
        self.write_event(EV_KEY, key, i32::from(pressed))?; self.write_event(EV_SYN, 0, 0)
    }
    fn write_event(&mut self, kind: u16, code: u16, value: i32) -> io::Result<()> {
        let mut bytes = [0u8; mem::size_of::<InputEvent>()];
        let offset = mem::size_of::<libc::timeval>();
        bytes[offset..offset + 2].copy_from_slice(&kind.to_ne_bytes());
        bytes[offset + 2..offset + 4].copy_from_slice(&code.to_ne_bytes());
        bytes[offset + 4..offset + 8].copy_from_slice(&value.to_ne_bytes());
        self.0.write_all(&bytes)
    }
}
fn ioctl_value(fd: libc::c_int, request: libc::c_ulong, value: libc::c_int) -> io::Result<()> {
    // SAFETY: these uinput bit-setting ioctls accept an integer value and fd is open.
    if unsafe { libc::ioctl(fd, request, value) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}
impl Drop for Device { fn drop(&mut self) { // SAFETY: the owned device remains open during destruction.
    unsafe { libc::ioctl(self.0.as_raw_fd(), UI_DEV_DESTROY); }
} }
