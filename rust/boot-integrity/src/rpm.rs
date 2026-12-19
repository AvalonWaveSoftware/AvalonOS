//! Shared fail-closed RPM verification policy.
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const PACKAGES: &[&str] = &["-V", "avalonos-integrity", "avalonos-cis", "avalonos-scap-l2", "avalonos-hw", "avalonos-dnf-config", "avalonos", "avalonos-rs"];
pub const CRITICAL_CONFIGS: &[&str] = &[
    "/etc/pam.d/avalonos-rebaseline",
    "/etc/dnf/libdnf5-plugins/actions.d/avalonos-boot-baseline.actions",
    "/etc/dnf/libdnf5-plugins/actions.d/00-avalonos-autoupdate-guard.actions",
];

/// Classify an entire command result; any uncertainty is a failure.
pub fn classify(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> Result<&'static str, &'static str> {
    let text = std::str::from_utf8(stdout).map_err(|_| "invalid rpm output")?;
    if !stderr.is_empty() { return Err("rpm verification reported an error"); }
    let mut warning = false;
    for line in text.lines() {
        let bytes = line.as_bytes();
        if bytes.len() < 12 || !bytes[..9].iter().zip(b"SM5DLUGTP").all(|(b, expected)| *b == b'.' || b == expected) || bytes[..9].iter().all(|b| *b == b'.') || bytes[9] != b' ' {
            return Err("rpm reported a changed or missing file");
        }
        let rest = line[10..].trim_start();
        let Some(path) = rest.strip_prefix("c ").map(str::trim) else { return Err("rpm reported a changed or missing file"); };
        if !path.starts_with('/') || path.chars().any(char::is_control) || CRITICAL_CONFIGS.contains(&path) { return Err("rpm reported a changed or missing file"); }
        warning = true;
    }
    match code {
        Some(0) if !warning => Ok("pass"),
        Some(1) if warning => Ok("warn"),
        _ => Err("rpm verification failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_fails_closed_and_matches_only_exact_paths() {
        assert!(PACKAGES.contains(&"avalonos-rs"));
        for path in CRITICAL_CONFIGS {
            assert!(classify(Some(1), format!("S.5......  c {path}\n").as_bytes(), b"").is_err());
        }
        for path in ["/tmp/avalonos-boot-baseline.actions", "/etc/pam.d/avalonos-rebaseline.bak", "/etc/pam.d/../pam.d/avalonos-rebaseline", "/etc/example"] {
            assert_eq!(classify(Some(1), format!("S.5......  c {path}\n").as_bytes(), b""), Ok("warn"));
        }
        for line in ["missing     /file\n", "S.5......  g /file\n", "S.5......    /file\n", "bad\n", "S.5......  c \n"] {
            assert!(classify(Some(1), line.as_bytes(), b"").is_err());
        }
        for i in 0..9 {
            let mut flags = *b".........";
            flags[i] = b'?';
            assert!(classify(Some(1), format!("{}  c /etc/example\n", std::str::from_utf8(&flags).expect("flags")).as_bytes(), b"").is_err());
            flags[i] = b"SM5DLUGTP"[i];
            assert_eq!(classify(Some(1), format!("{}  c /etc/example\n", std::str::from_utf8(&flags).expect("flags")).as_bytes(), b""), Ok("warn"));
        }
        for flags in ["SSSSSSSSS", "........."] {
            assert!(classify(Some(1), format!("{flags}  c /etc/example\n").as_bytes(), b"").is_err());
        }
        assert!(classify(Some(0), &[255], b"").is_err());
        assert!(classify(Some(0), b"", b"error").is_err());
        assert!(classify(Some(2), b"", b"").is_err());
        assert!(classify(None, b"", b"").is_err());
        assert!(classify(Some(1), b"", b"").is_err());
        assert_eq!(classify(Some(0), b"", b""), Ok("pass"));
    }
}

pub fn check_autoupdate_attributes(uid: u32, gid: u32, target: &Path) -> Result<&'static str, &'static str> {
    if uid != 0 || gid != 0 { return Err("autoupdate link owner is not root"); }
    if target.as_os_str() != Path::new("/usr/share/avalonos/autoupdate/security.conf").as_os_str() &&
        target.as_os_str() != Path::new("/usr/share/avalonos/autoupdate/all.conf").as_os_str() {
        return Err("autoupdate link target is not allowed");
    }
    Ok("pass")
}
pub fn check_autoupdate_link(path: &Path) -> Result<&'static str, &'static str> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("pass"),
        Err(_) => return Err("autoupdate link metadata unreadable"),
    };
    if !meta.file_type().is_symlink() { return Err("autoupdate config is not a symlink"); }
    if meta.uid() != 0 || meta.gid() != 0 { return Err("autoupdate link owner is not root"); }
    let target = fs::read_link(path).map_err(|_| "autoupdate link target is not allowed")?;
    check_autoupdate_attributes(meta.uid(), meta.gid(), &target)
}
