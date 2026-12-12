//! Format and durable creation of the installation hardening marker.
use std::io;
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

pub fn write(root: &Path) -> io::Result<()> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid system time"))?
        .as_secs();
    crate::atomic_write(&root.join("var/lib/avalonos"), "hardening.ok", render(time).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_is_strict_and_bounded() {
        assert_eq!(render(123), "avalonos-hardening v1\ncreated=123\n");
        assert!(valid(render(123).as_bytes()));
        for bad in [b"".as_slice(), b"avalonos-hardening v2\ncreated=1\n", b"avalonos-hardening v1\ncreated=\n", b"avalonos-hardening v1\ncreated=1x\n", b"avalonos-hardening v1\ncreated=1", b"avalonos-hardening v1\ncreated=1\nextra\n"] {
            assert!(!valid(bad));
        }
        assert!(!valid(format!("{FORMAT_V1}created={}\n", "1".repeat(256)).as_bytes()));
    }

    #[test]
    fn installer_uses_marker_writer() {
        let kickstart = include_str!("../../../kickstart/AvalonOS.ks");
        assert!(kickstart.contains("hardening-verify --write-marker"));
        assert!(!kickstart.contains("PYMARKER"));
    }
}
