//! Format and durable creation of the installation hardening marker.
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const FORMAT_V1: &str = "avalonos-hardening v1\n";

pub fn render(time_secs: u64) -> String {
    format!("{FORMAT_V1}created={time_secs}\n")
}

pub fn valid(bytes: &[u8]) -> bool {
    if bytes.len() > 256 { return false; }
    let Some(rest) = bytes.strip_prefix(FORMAT_V1.as_bytes()) else { return false };
    let Some(rest) = rest.strip_prefix(b"created=") else { return false };
    let Some(digits) = rest.strip_suffix(b"\n") else { return false };
    !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
}

/// Check the opened file, including its owner, permissions and bounded contents.
pub fn check(root: &Path, uid: u32) -> bool {
    let Ok(dir) = crate::private_dir(root, Path::new("var/lib/avalonos"), uid) else { return false };
    check_at(&dir, uid)
}

pub fn check_at(dir: &File, uid: u32) -> bool {
    let Ok(file) = crate::open_at(dir, "hardening.ok", nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_NONBLOCK, nix::sys::stat::Mode::empty()) else { return false };
    if !matches!(file.metadata(), Ok(m) if m.is_file() && m.uid() == uid && m.mode() & 0o7777 == 0o600 && m.len() > 0 && m.len() <= 256) { return false; }
    let mut bytes = Vec::new();
    file.take(257).read_to_end(&mut bytes).is_ok() && valid(&bytes)
}

pub fn write(root: &Path) -> io::Result<()> {
    write_with_euid(root, nix::unistd::Uid::effective().as_raw())
}

fn write_with_euid(root: &Path, euid: u32) -> io::Result<()> {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::Mode;
    if euid != 0 { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "marker writer must run as root")); }
    let dir = crate::private_dir(root, Path::new("var/lib/avalonos"), 0)?;
    let runtime = crate::private_dir(root, Path::new("run/avalonos"), 0)?;
    let fd = openat(&runtime, "boot-baseline.lock", OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::from_bits_truncate(0o600)).map_err(io::Error::from)?;
    let lock = std::fs::File::from(fd);
    let meta = lock.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o7777 != 0o600 { return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid lock")); }
    lock.lock()?;
    let time = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid system time"))?.as_secs();
    crate::atomic_write_at(&dir, "hardening.ok", render(time).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_root_writer_is_refused() {
        let d = tempfile::tempdir().expect("tempdir");
        assert_eq!(write_with_euid(d.path(), 1).expect_err("refused").kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn format_is_strict_and_bounded() {
        assert_eq!(render(123), "avalonos-hardening v1\ncreated=123\n");
        assert!(valid(render(123).as_bytes()));
        for bad in [b"".as_slice(), b"avalonos-hardening v2\ncreated=1\n", b"avalonos-hardening v1\ncreated=\n", b"avalonos-hardening v1\ncreated=1x\n", b"avalonos-hardening v1\ncreated=1", b"avalonos-hardening v1\ncreated=1\nextra\n"] {
            assert!(!valid(bad));
        }
        assert!(!valid(format!("{FORMAT_V1}created={}\n", "1".repeat(256)).as_bytes()));
    }

}
