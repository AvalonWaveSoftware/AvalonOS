//! Unattended updates. The selected configuration and all competing overrides
//! are checked before the shared repository policy gate is run.
use crate::autoupdate::core::{self, CoreError, Runner};
use nix::fcntl::{readlinkat, renameat};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{ExitStatus, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LINK: &str = "50-avalonos-autoupdate.conf";
const SECURITY: &str = "/usr/share/avalonos/autoupdate/security.conf";
const ALL: &str = "/usr/share/avalonos/autoupdate/all.conf";
const DEPRECATED_AUTOMATIC: &str = "/etc/dnf/dnf5-plugins/automatic.conf";
const LIMIT: u64 = 65536;
const CHILD_TAIL_BYTES: usize = 2048;
const CHILD_MAX_LINES: usize = 64;
const CHILD_REDACT_MAX_BYTES: usize = 8 * 1024 * 1024;
const SHORT: Duration = Duration::from_secs(120);
const LONG: Duration = Duration::from_secs(7200);
const SECURITY_TEXT: &str = include_str!("../data/autoupdate/security.conf");
const ALL_TEXT: &str = include_str!("../data/autoupdate/all.conf");
const DIST_TEXT: &str = include_str!("../data/autoupdate/50-avalonos.conf");

fn owner(root: &Path) -> u32 { if root == Path::new("/") { 0 } else { nix::unistd::geteuid().as_raw() } }
fn dir(path: &Path, uid: u32) -> Result<File, CoreError> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    let m = f.metadata()?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o7777 != 0o755 { return Err(CoreError::Invalid("unsafe directory")); }
    Ok(f)
}
fn runtime(root: &Path) -> Result<File, CoreError> {
    let path = root.join("run/avalonos-autoupdate");
    let created = match fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => true, Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false, Err(e) => return Err(e.into()),
    };
    if created {
        let f = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path)?;
        f.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    dir(&path, owner(root))
}
fn at_path(dir: &File, name: &str) -> String { format!("/proc/self/fd/{}/{}", dir.as_raw_fd(), name) }
fn read_file(path: &Path, uid: u32) -> Result<String, CoreError> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != uid || m.nlink() != 1 || m.mode() & 0o7777 != 0o644 { return Err(CoreError::Invalid("unsafe config")); }
    let mut data = Vec::new(); f.take(LIMIT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > LIMIT { return Err(CoreError::Invalid("config too large")); }
    String::from_utf8(data).map_err(|_| CoreError::Invalid("invalid config encoding"))
}
fn overrides(text: &str) -> Result<(), CoreError> {
    let mut section = "";
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len()-1];
            if !matches!(section, "commands" | "emitters") { return Err(CoreError::Invalid("conflicting section")); }
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(CoreError::Invalid("invalid config"))?;
        let (key, value) = (key.trim(), value.trim());
        let safe = match (section, key) {
            ("commands", "reboot") => value == "never",
            ("commands", "apply_updates" | "download_updates") | ("emitters", "emit_no_updates") => matches!(value, "yes" | "no"),
            ("commands", "network_online_timeout" | "random_sleep") => value.parse::<u32>().is_ok_and(|n| n <= 86400),
            _ => false,
        };
        if !safe { return Err(CoreError::Invalid("conflicting config")); }
    }
    Ok(())
}
fn config(root: &Path) -> Result<&'static str, CoreError> {
    let uid = owner(root);
    let dnf = dir(&root.join("etc/dnf"), uid)?;
    let dropins = dir(&root.join("etc/dnf/automatic.conf.d"), uid)?;
    let (mode, target, expected) = match readlinkat(&dropins, LINK)? {
        p if p == SECURITY => ("security", SECURITY, SECURITY_TEXT),
        p if p == ALL => ("all", ALL, ALL_TEXT),
        _ => return Err(CoreError::Invalid("invalid mode")),
    };
    if read_file(&root.join(target.trim_start_matches('/')), uid)? != expected { return Err(CoreError::Invalid("modified selected config")); }
    match read_file(Path::new(&at_path(&dnf, "automatic.conf")), uid) {
        Ok(text) => overrides(&text)?,
        Err(CoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let (dep_dir, dep_file) = DEPRECATED_AUTOMATIC
        .strip_prefix("/etc/dnf/")
        .and_then(|s| s.split_once('/'))
        .ok_or(CoreError::Invalid("invalid deprecated config path"))?;
    match dir(Path::new(&at_path(&dnf, dep_dir)), uid) {
        Ok(plugins) => match read_file(Path::new(&at_path(&plugins, dep_file)), uid) {
            Ok(text) => overrides(&text)?,
            Err(CoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        },
        Err(CoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut count = 0usize;
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dropins.as_raw_fd()))? {
        let entry = entry?; count = count.checked_add(1).ok_or(CoreError::Invalid("too many configs"))?;
        if count > 1024 { return Err(CoreError::Invalid("too many configs")); }
        let name = entry.file_name();
        let name = name.to_str().ok_or(CoreError::Invalid("invalid filename"))?;
        if name == LINK { continue; }
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) { return Err(CoreError::Invalid("invalid filename")); }
        overrides(&read_file(Path::new(&at_path(&dropins, name)), uid)?)?;
    }
    let dist = dir(&root.join("usr/share/dnf5/dnf5-plugins/automatic.conf.d"), uid)?;
    if read_file(Path::new(&at_path(&dist, "50-avalonos.conf")), uid)? != DIST_TEXT { return Err(CoreError::Invalid("modified distribution config")); }
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dist.as_raw_fd()))? {
        let entry = entry?;
        if entry.file_name() != "50-avalonos.conf" { return Err(CoreError::Invalid("unexpected distribution config")); }
    }
    Ok(mode)
}
fn status(dir: &File, uid: u32, value: &serde_json::Value) -> Result<(), CoreError> {
    let data = serde_json::to_vec(value)?;
    for n in 0..100u32 {
        let name = format!(".autoupdate.status.{}.{n}", std::process::id());
        let path = at_path(dir, &name);
        let mut f = match OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&path) {
            Ok(f) => f, Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue, Err(e) => return Err(e.into()),
        };
        let result = (|| -> Result<(), CoreError> {
            f.write_all(&data)?; f.write_all(b"\n")?; f.sync_all()?;
            f.set_permissions(fs::Permissions::from_mode(0o644))?; f.sync_all()?;
            let m = f.metadata()?;
            if m.uid() != uid || m.mode() & 0o7777 != 0o644 || !m.is_file() || m.nlink() != 1 { return Err(CoreError::Invalid("unsafe status temp")); }
            renameat(dir, name.as_str(), dir, "status.json")?; dir.sync_all()?; Ok(())
        })();
        if result.is_err() { let _ = fs::remove_file(path); }
        return result;
    }
    Err(CoreError::Invalid("status temp exhaustion"))
}
fn static_reason(msg: &'static str) -> String {
    let mut out = String::with_capacity(msg.len());
    for b in msg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('-');
        } else {
            out.push('?');
        }
    }
    if out.is_empty() { "invalid".into() } else { out }
}

fn io_error_reason(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::NotFound => "not-found",
        io::ErrorKind::PermissionDenied => "permission-denied",
        io::ErrorKind::AlreadyExists => "already-exists",
        io::ErrorKind::InvalidInput => "invalid-input",
        io::ErrorKind::InvalidData => "invalid-data",
        io::ErrorKind::TimedOut => "timeout",
        io::ErrorKind::WriteZero => "write-zero",
        io::ErrorKind::BrokenPipe => "broken-pipe",
        io::ErrorKind::Interrupted => "interrupted",
        io::ErrorKind::WouldBlock => "would-block",
        _ => match e.raw_os_error() {
            Some(libc::EISDIR) => "is-a-directory",
            Some(libc::ENOTDIR) => "not-a-directory",
            Some(libc::EROFS) => "read-only-filesystem",
            Some(libc::ENOSPC) => "no-space",
            Some(libc::ELOOP) => "symlink-loop",
            _ => "io-error",
        },
    }
}

fn core_error_reason(err: &CoreError) -> String {
    match err {
        CoreError::Invalid(msg) => static_reason(msg),
        CoreError::Io(e) => io_error_reason(e).into(),
        CoreError::Unauthorized => "unauthorized".into(),
        CoreError::Timeout => "timeout".into(),
        CoreError::OutputLimit => "output-limit".into(),
        CoreError::QuiescenceFailed => "quiescence-failed".into(),
        CoreError::ScanFailed(_) => "scan-failed".into(),
        CoreError::ScanError => "scan-error".into(),
        CoreError::HistoryFailed => "history-failed".into(),
        CoreError::Json(_) => "json-error".into(),
        CoreError::Untrusted(_) => "untrusted-key".into(),
    }
}

fn child_error_rc(err: &CoreError) -> &'static str {
    match err {
        CoreError::Timeout => "timeout",
        CoreError::OutputLimit => "output-limit",
        CoreError::QuiescenceFailed => "quiescence",
        _ => "spawn",
    }
}

fn non_child_error_rc(err: &CoreError) -> &'static str {
    match err {
        CoreError::Timeout => "timeout",
        CoreError::OutputLimit => "output-limit",
        CoreError::QuiescenceFailed => "quiescence",
        _ => "none",
    }
}

fn status_reason_rc(step: &'static str, status: ExitStatus) -> (&'static str, String) {
    if let Some(sig) = status.signal() {
        ("signal", format!("signal-{sig}"))
    } else if let Some(code) = status.code() {
        let reason = if step == "scan" {
            if code == 2 { "scan-failed" } else { "scan-error" }
        } else {
            "nonzero-exit"
        };
        (reason, code.to_string())
    } else {
        ("unknown-status", "unknown".into())
    }
}

fn tail_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

fn sanitize_line(line: &str) -> String {
    core::sanitize_line(line)
}

fn contains_ascii_ci(haystack: &str, needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.as_bytes().windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

fn is_url_authority_terminator(b: u8) -> bool {
    matches!(
        b,
        b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'<' | b'>'
    )
}

fn redact_url_userinfo(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(rel) = input[i..].find("//") {
            let Some(auth_start) = i.checked_add(rel).and_then(|v| v.checked_add(2)) else {
                out.push_str(&input[i..]);
                break;
            };
            out.push_str(&input[i..auth_start]);
            let mut auth_end = auth_start;
            while auth_end < bytes.len() && !is_url_authority_terminator(bytes[auth_end]) {
                auth_end += 1;
            }
            let auth = &input[auth_start..auth_end];
            if let Some(at) = auth.rfind('@') {
                out.push_str("[REDACTED]@");
                out.push_str(&auth[at + 1..]);
            } else {
                out.push_str(auth);
            }
            i = auth_end;
        } else {
            out.push_str(&input[i..]);
            break;
        }
    }
    out
}

fn redact_bare_credentials(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if is_url_authority_terminator(bytes[i]) {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !is_url_authority_terminator(bytes[i]) {
            i += 1;
        }
        let tok = &input[start..i];
        if let Some(at) = tok.rfind('@') {
            let userinfo = &tok[..at];
            let host = &tok[at + 1..];
            if userinfo != "[REDACTED]"
                && userinfo.find(':').is_some_and(|c| c > 0 && c + 1 < userinfo.len())
            {
                out.push_str("[REDACTED]@");
                out.push_str(host);
                continue;
            }
        }
        out.push_str(tok);
    }
    out
}

fn is_header_secret_key(lower: &[u8]) -> bool {
    matches!(
        lower,
        b"authorization"
            | b"proxy-authorization"
            | b"proxy_authorization"
            | b"x-api-key"
            | b"x-auth-token"
            | b"cookie"
            | b"set-cookie"
    )
}

fn has_secret_suffix(lower: &[u8]) -> bool {
    lower.ends_with(b"_password")
        || lower.ends_with(b"-password")
        || lower.ends_with(b"_passwd")
        || lower.ends_with(b"-passwd")
        || lower.ends_with(b"_passphrase")
        || lower.ends_with(b"-passphrase")
        || lower.ends_with(b"_secret")
        || lower.ends_with(b"-secret")
        || lower.ends_with(b"_token")
        || lower.ends_with(b"-token")
        || lower.ends_with(b"_apikey")
        || lower.ends_with(b"-apikey")
        || lower.ends_with(b"_api_key")
        || lower.ends_with(b"-api-key")
        || lower.ends_with(b"_private_key")
        || lower.ends_with(b"-private-key")
        || lower.ends_with(b"_client_key")
        || lower.ends_with(b"-client-key")
        || lower.ends_with(b"_client_cert")
        || lower.ends_with(b"-client-cert")
        || lower.ends_with(b"_username")
        || lower.ends_with(b"-username")
        || lower.ends_with(b"_credential")
        || lower.ends_with(b"-credential")
        || lower.ends_with(b"_credentials")
        || lower.ends_with(b"-credentials")
}

fn classify_secret_key(ident: &[u8]) -> Option<bool> {
    if ident.is_empty() {
        return None;
    }
    let is_long_flag = ident.starts_with(b"--");
    let core_ident = ident.strip_prefix(b"--").unwrap_or(ident);
    if core_ident.is_empty() {
        return None;
    }
    let tail_start = core_ident.len().saturating_sub(64);
    let tail = &core_ident[tail_start..];
    let mut lower = [0u8; 64];
    for (dst, &src) in lower.iter_mut().zip(tail.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let s = &lower[..tail.len()];
    if core_ident.len() <= 64 {
        if !is_long_flag && is_header_secret_key(s) {
            return Some(true);
        }
        let exact_kv = matches!(
            s,
            b"password"
                | b"passwd"
                | b"passphrase"
                | b"secret"
                | b"token"
                | b"apikey"
                | b"api_key"
                | b"api-key"
                | b"private_key"
                | b"private-key"
                | b"sslclientkey"
                | b"sslclientcert"
                | b"ssl_client_key"
                | b"ssl-client-key"
                | b"ssl_client_cert"
                | b"ssl-client-cert"
                | b"username"
                | b"proxy_username"
                | b"proxy-username"
                | b"proxy_user"
                | b"proxy-user"
                | b"proxyuser"
                | b"credential"
                | b"credentials"
        );
        if exact_kv {
            return Some(false);
        }
    }
    if has_secret_suffix(s) { Some(false) } else { None }
}

fn is_url_segment_terminator(b: u8) -> bool {
    matches!(
        b,
        b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'<' | b'>'
    )
}

fn is_url_query_value_terminator(b: u8) -> bool {
    matches!(
        b,
        b'&' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'<' | b'>'
    )
}

fn is_secret_path_segment(seg: &[u8]) -> bool {
    if seg.is_empty() || seg.len() > 64 {
        return false;
    }
    let mut lower = [0u8; 64];
    for (dst, &src) in lower.iter_mut().zip(seg.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let s = &lower[..seg.len()];
    matches!(
        s,
        b"token"
            | b"tokens"
            | b"access_token"
            | b"access-token"
            | b"auth_token"
            | b"auth-token"
            | b"apikey"
            | b"api_key"
            | b"api-key"
            | b"secret"
            | b"secrets"
            | b"sig"
            | b"signature"
    )
}

fn is_secret_query_key(key: &[u8]) -> bool {
    if key.is_empty() {
        return false;
    }
    let tail_start = key.len().saturating_sub(64);
    let tail = &key[tail_start..];
    let mut lower = [0u8; 64];
    for (dst, &src) in lower.iter_mut().zip(tail.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let s = &lower[..tail.len()];
    if key.len() <= 64
        && matches!(
            s,
            b"sig"
                | b"signature"
                | b"token"
                | b"auth"
                | b"authorization"
                | b"jwt"
                | b"key"
                | b"apikey"
                | b"api_key"
                | b"api-key"
                | b"secret"
                | b"password"
                | b"passwd"
                | b"pass"
                | b"pwd"
                | b"passphrase"
                | b"credential"
                | b"credentials"
                | b"username"
                | b"proxy_username"
                | b"proxy-username"
                | b"proxy_user"
                | b"proxy-user"
                | b"proxyuser"
                | b"sslclientkey"
                | b"sslclientcert"
        )
    {
        return true;
    }
    has_secret_suffix(s)
        || s.ends_with(b"_sig")
        || s.ends_with(b"-sig")
        || s.ends_with(b"_signature")
        || s.ends_with(b"-signature")
        || s.ends_with(b"_key")
        || s.ends_with(b"-key")
        || s.ends_with(b"_auth")
        || s.ends_with(b"-auth")
}

fn redact_url_paths_and_queries(input: &str) -> String {
    const MARKER: &[u8] = b"[REDACTED]";
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            let seg_start = i + 1;
            let mut seg_end = seg_start;
            while seg_end < bytes.len() && !is_url_segment_terminator(bytes[seg_end]) {
                seg_end += 1;
            }
            if is_secret_path_segment(&bytes[seg_start..seg_end])
                && seg_end < bytes.len()
                && bytes[seg_end] == b'/'
            {
                let val_start = seg_end + 1;
                let mut val_end = if bytes[val_start..].starts_with(MARKER) {
                    val_start + MARKER.len()
                } else {
                    val_start
                };
                while val_end < bytes.len() && !is_url_segment_terminator(bytes[val_end]) {
                    val_end += 1;
                }
                if val_end > val_start {
                    out.push_str(&input[i..val_start]);
                    out.push_str("[REDACTED]");
                    i = val_end;
                    continue;
                }
            }
            out.push_str(&input[i..seg_end]);
            i = seg_end;
        } else if matches!(bytes[i], b'?' | b'&') {
            out.push(bytes[i] as char);
            i += 1;
            let key_start = i;
            let mut k = key_start;
            while k < bytes.len()
                && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-' | b'.'))
            {
                k += 1;
            }
            if k > key_start
                && k < bytes.len()
                && bytes[k] == b'='
                && is_secret_query_key(&bytes[key_start..k])
            {
                let val_start = k + 1;
                let mut val_end = if bytes[val_start..].starts_with(MARKER) {
                    val_start + MARKER.len()
                } else {
                    val_start
                };
                while val_end < bytes.len() && !is_url_query_value_terminator(bytes[val_end]) {
                    val_end += 1;
                }
                if val_end > val_start {
                    out.push_str(&input[key_start..val_start]);
                    out.push_str("[REDACTED]");
                    i = val_end;
                }
            }
        } else {
            let Some(ch) = input[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_cli_flag_boundary(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'(' | b'[' | b'{' | b'"' | b'\'' | b',' | b';'
    )
}

fn skip_cli_value(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len() {
        return None;
    }
    let first = bytes[start];
    if matches!(first, b' ' | b'\t' | b'\r' | b'\n' | b')' | b']' | b'}') {
        return None;
    }
    if first == b'"' || first == b'\'' {
        let mut j = start + 1;
        while j < bytes.len() {
            if bytes[j] == b'\\' && j + 1 < bytes.len() && bytes[j + 1] < 0x80 {
                j += 2;
                continue;
            }
            if bytes[j] == first {
                return Some(j + 1);
            }
            j += 1;
        }
        return Some(bytes.len());
    }
    let mut j = start;
    while j < bytes.len()
        && !matches!(
            bytes[j],
            b' ' | b'\t' | b'\r' | b'\n' | b')' | b']' | b'}' | b'"' | b'\''
        )
    {
        j += 1;
    }
    if j > start { Some(j) } else { None }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_url_query_key_start(bytes: &[u8], ident_start: usize) -> bool {
    let mut k = ident_start;
    while k > 0
        && (bytes[k - 1].is_ascii_alphanumeric() || matches!(bytes[k - 1], b'_' | b'-' | b'.'))
    {
        k -= 1;
    }
    k > 0 && matches!(bytes[k - 1], b'?' | b'&')
}

fn skip_secret_value(bytes: &[u8], start: usize, in_query: bool) -> Option<usize> {
    if start >= bytes.len() {
        return None;
    }
    let first = bytes[start];
    if in_query {
        if is_url_query_value_terminator(first) {
            return None;
        }
        let mut j = start;
        while j < bytes.len() && !is_url_query_value_terminator(bytes[j]) {
            j += 1;
        }
        return if j > start { Some(j) } else { None };
    }
    if matches!(first, b' ' | b'\t' | b'\r' | b'\n' | b'&' | b'<' | b'>') {
        return None;
    }
    if first == b'"' || first == b'\'' {
        let mut j = start + 1;
        while j < bytes.len() {
            if bytes[j] == b'\\' && j + 1 < bytes.len() && bytes[j + 1] < 0x80 {
                j += 2;
                continue;
            }
            if bytes[j] == first {
                return Some(j + 1);
            }
            j += 1;
        }
        return Some(bytes.len());
    }
    let mut j = start;
    while j < bytes.len()
        && !matches!(
            bytes[j],
            b' ' | b'\t' | b'\r' | b'\n' | b'&' | b'"' | b'\'' | b'<' | b'>'
        )
    {
        j += 1;
    }
    if j > start { Some(j) } else { None }
}

fn redact_headers_and_kv(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ident_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &bytes[start..i];
            if ident.eq_ignore_ascii_case(b"bearer") && i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                let mut val_start = i;
                while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                    val_start += 1;
                }
                if let Some(val_end) = skip_secret_value(bytes, val_start, false) {
                    out.push_str(&input[start..val_start]);
                    out.push_str("[REDACTED]");
                    i = val_end;
                    continue;
                }
            }
            if ident.eq_ignore_ascii_case(b"--user") || ident.eq_ignore_ascii_case(b"--proxy-user") {
                if i < bytes.len() && bytes[i] == b'=' {
                    let val_start = i + 1;
                    if let Some(val_end) = skip_cli_value(bytes, val_start) {
                        out.push_str(&input[start..val_start]);
                        out.push_str("[REDACTED]");
                        i = val_end;
                        continue;
                    }
                } else if i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                    let mut val_start = i;
                    while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                        val_start += 1;
                    }
                    if let Some(val_end) = skip_cli_value(bytes, val_start) {
                        let val = &bytes[val_start..val_end];
                        if !val.starts_with(b"-") || val.contains(&b':') {
                            out.push_str(&input[start..val_start]);
                            out.push_str("[REDACTED]");
                            i = val_end;
                            continue;
                        }
                    }
                }
            }
            if (ident == b"-u" || ident == b"-U")
                && (start == 0 || is_cli_flag_boundary(bytes[start - 1]))
            {
                if i < bytes.len() && bytes[i] == b'=' {
                    let val_start = i + 1;
                    if let Some(val_end) = skip_cli_value(bytes, val_start) {
                        out.push_str(&input[start..val_start]);
                        out.push_str("[REDACTED]");
                        i = val_end;
                        continue;
                    }
                } else if i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                    let mut val_start = i;
                    while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                        val_start += 1;
                    }
                    if let Some(val_end) = skip_cli_value(bytes, val_start) {
                        if bytes[val_start..val_end].contains(&b':') {
                            out.push_str(&input[start..val_start]);
                            out.push_str("[REDACTED]");
                            i = val_end;
                            continue;
                        }
                    }
                }
            }
            if let Some(is_header) = classify_secret_key(ident) {
                let mut j = i;
                if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                    j += 1;
                }
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
                    let sep = bytes[j];
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    if is_header && sep == b':' {
                        out.push_str(&input[start..j]);
                        if j < bytes.len() {
                            out.push_str("[REDACTED]");
                        }
                        break;
                    }
                    let in_query = sep == b'=' && is_url_query_key_start(bytes, start);
                    if let Some(val_end) = skip_secret_value(bytes, j, in_query) {
                        out.push_str(&input[start..j]);
                        out.push_str("[REDACTED]");
                        i = val_end;
                        continue;
                    }
                } else if ident.starts_with(b"--")
                    && j > i
                    && matches!(bytes[j - 1], b' ' | b'\t')
                    && j < bytes.len()
                    && bytes[j] != b'-'
                {
                    if let Some(val_end) = skip_secret_value(bytes, j, false) {
                        out.push_str(&input[start..j]);
                        out.push_str("[REDACTED]");
                        i = val_end;
                        continue;
                    }
                }
            }
            out.push_str(&input[start..i]);
        } else {
            let Some(ch) = input[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

enum PemMarker {
    None,
    Begin,
    End,
    BeginAndEnd,
    Ambiguous,
}

fn classify_pem_marker(line: &str) -> PemMarker {
    if !contains_ascii_ci(line, b"----") {
        return PemMarker::None;
    }
    let has_private_key = contains_ascii_ci(line, b"private key")
        || contains_ascii_ci(line, b"secret key");
    let has_private = has_private_key || contains_ascii_ci(line, b"private");
    let has_begin = contains_ascii_ci(line, b"----begin");
    let has_end = contains_ascii_ci(line, b"----end");
    if has_begin && has_end && has_private {
        PemMarker::BeginAndEnd
    } else if has_begin && has_private {
        PemMarker::Begin
    } else if has_end && has_private {
        PemMarker::End
    } else if has_private_key {
        PemMarker::Ambiguous
    } else {
        PemMarker::None
    }
}

fn push_bounded_line(ring: &mut VecDeque<(String, bool)>, line: String, truncated: bool) {
    if ring.len() >= CHILD_MAX_LINES {
        let _ = ring.pop_front();
    }
    ring.push_back((line, truncated));
}

fn push_redacted_marker(ring: &mut VecDeque<(String, bool)>) {
    if ring.back().map(|(s, _)| s.as_str()) != Some("[REDACTED]") {
        push_bounded_line(ring, "[REDACTED]".into(), false);
    }
}

fn redact_single_line(line: &str) -> String {
    let step1 = redact_url_userinfo(line);
    let step2 = redact_headers_and_kv(&step1);
    let step3 = redact_url_paths_and_queries(&step2);
    let step4 = redact_bare_credentials(&step3);
    sanitize_line(&step4)
}

fn prepare_child_lines(raw: &[u8]) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    // Fail closed if a stream exceeds the bounded capture cap: we cannot safely
    // determine PEM or credential state from an arbitrary cut, so drop it.
    if raw.len() > CHILD_REDACT_MAX_BYTES {
        return Vec::new();
    }
    let trimmed = raw.strip_suffix(b"\n").unwrap_or(raw);
    let mut ring: VecDeque<(String, bool)> = VecDeque::with_capacity(CHILD_MAX_LINES);
    let mut in_private_key = false;

    for raw_line in trimmed.split(|&b| b == b'\n') {
        let decoded = String::from_utf8_lossy(raw_line);
        match classify_pem_marker(&decoded) {
            PemMarker::BeginAndEnd => {
                in_private_key = false;
                push_redacted_marker(&mut ring);
            }
            PemMarker::Begin => {
                in_private_key = true;
                push_redacted_marker(&mut ring);
            }
            PemMarker::End => {
                if !in_private_key {
                    ring.clear();
                }
                in_private_key = false;
                push_redacted_marker(&mut ring);
            }
            PemMarker::Ambiguous => {
                ring.clear();
                in_private_key = true;
                push_redacted_marker(&mut ring);
            }
            PemMarker::None => {
                if in_private_key {
                    push_redacted_marker(&mut ring);
                } else {
                    let redacted = redact_single_line(&decoded);
                    let truncated = redacted.len() > CHILD_TAIL_BYTES;
                    let bounded = if truncated {
                        tail_str(&redacted, CHILD_TAIL_BYTES).to_owned()
                    } else {
                        redacted
                    };
                    push_bounded_line(&mut ring, bounded, truncated);
                }
            }
        }
    }

    let mut kept: Vec<String> = Vec::new();
    let mut used_bytes = 0usize;
    while let Some((line, truncated)) = ring.pop_back() {
        if truncated {
            if kept.is_empty() {
                kept.push(line);
            }
            break;
        }
        let needed = if kept.is_empty() {
            line.len()
        } else {
            match used_bytes.checked_add(1).and_then(|v| v.checked_add(line.len())) {
                Some(v) => v,
                None => break,
            }
        };
        if needed > CHILD_TAIL_BYTES {
            break;
        }
        used_bytes = needed;
        kept.push(line);
    }
    kept.reverse();
    kept
}

fn log_both(line: &str, stdout: &mut dyn Write, stderr: &mut dyn Write) {
    let _ = writeln!(stdout, "{line}");
    let _ = writeln!(stderr, "{line}");
}

fn log_fail_line_with_flags(
    step: &'static str,
    reason: &str,
    rc: &str,
    recovery_required: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) {
    let line = if recovery_required {
        format!("AVALONOS_AUTOUPDATE_FAIL step={step} reason={reason} rc={rc} recovery_required=1")
    } else {
        format!("AVALONOS_AUTOUPDATE_FAIL step={step} reason={reason} rc={rc}")
    };
    log_both(&line, stdout, stderr);
}

fn log_fail_line(step: &'static str, reason: &str, rc: &str, stdout: &mut dyn Write, stderr: &mut dyn Write) {
    log_fail_line_with_flags(step, reason, rc, false, stdout, stderr);
}

fn repository_keys_trusted(runner: &dyn Runner, selection: &[String]) -> Result<(), String> {
    crate::repo_keys::ensure_trusted_for(|prog, args| {
        let owned: Vec<String> = args.iter().copied().map(str::to_owned).collect();
        let out = runner.run(prog, &owned, None, SHORT).map_err(|_| ())?;
        if !out.status.success() {
            return Err(());
        }
        Ok(out.stdout)
    }, selection)
    .map_err(|error| error.message)
}

fn log_prepared_child_streams(
    step: &'static str,
    out_lines: &[String],
    err_lines: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) {
    let max_each = CHILD_MAX_LINES / 2;
    let err_limit = if out_lines.len() < max_each {
        CHILD_MAX_LINES.saturating_sub(out_lines.len())
    } else {
        max_each
    };
    let err_keep = err_lines.len().min(err_limit);
    let out_limit = CHILD_MAX_LINES.saturating_sub(err_keep);
    let out_keep = out_lines.len().min(out_limit);
    let out_start = out_lines.len().saturating_sub(out_keep);
    let err_start = err_lines.len().saturating_sub(err_keep);
    for line in &out_lines[out_start..] {
        let msg = format!("AVALONOS_AUTOUPDATE_CHILD step={step} stream=stdout: {line}");
        log_both(&msg, stdout, stderr);
    }
    for line in &err_lines[err_start..] {
        let msg = format!("AVALONOS_AUTOUPDATE_CHILD step={step} stream=stderr: {line}");
        log_both(&msg, stdout, stderr);
    }
}

fn log_child_streams(step: &'static str, out_bytes: &[u8], err_bytes: &[u8], stdout: &mut dyn Write, stderr: &mut dyn Write) {
    let out_lines = prepare_child_lines(out_bytes);
    let err_lines = prepare_child_lines(err_bytes);
    log_prepared_child_streams(step, &out_lines, &err_lines, stdout, stderr);
}

fn log_child_status_failure(step: &'static str, status: ExitStatus, out_bytes: &[u8], err_bytes: &[u8], stdout: &mut dyn Write, stderr: &mut dyn Write) {
    let (reason, rc) = status_reason_rc(step, status);
    log_fail_line(step, reason, &rc, stdout, stderr);
    log_child_streams(step, out_bytes, err_bytes, stdout, stderr);
}

fn log_captured_child_failure(step: &'static str, captured: &CapturedChild, stdout: &mut dyn Write, stderr: &mut dyn Write) {
    let (reason, rc) = status_reason_rc(step, captured.status);
    log_fail_line(step, reason, &rc, stdout, stderr);
    log_prepared_child_streams(step, &captured.stdout_lines, &captured.stderr_lines, stdout, stderr);
}

fn log_child_error_failure(step: &'static str, err: &CoreError, stdout: &mut dyn Write, stderr: &mut dyn Write) {
    let reason = core_error_reason(err);
    let rc = child_error_rc(err);
    log_fail_line(step, &reason, rc, stdout, stderr);
}

fn log_non_child_failure(step: &'static str, err: &CoreError, stdout: &mut dyn Write, stderr: &mut dyn Write) {
    let reason = core_error_reason(err);
    let rc = non_child_error_rc(err);
    log_fail_line(step, &reason, rc, stdout, stderr);
}

struct CapturedChild {
    status: ExitStatus,
    stdout_lines: Vec<String>,
    stderr_lines: Vec<String>,
}

struct ScanCapture<'a> {
    inner: &'a dyn Runner,
    failed: RefCell<Option<CapturedChild>>,
}

impl Runner for ScanCapture<'_> {
    fn run(&self, prog: &'static str, args: &[String], stdin: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
        let out = self.inner.run(prog, args, stdin, timeout)?;
        if out.status.signal().is_some() || !matches!(out.status.code(), Some(0 | 1)) {
            *self.failed.borrow_mut() = Some(CapturedChild {
                status: out.status,
                stdout_lines: prepare_child_lines(&out.stdout),
                stderr_lines: prepare_child_lines(&out.stderr),
            });
        }
        Ok(out)
    }
}

fn build_record(
    mode: &'static str,
    result: &'static str,
    reboot_pending: bool,
    stock: bool,
    failed_step: Option<&'static str>,
    recovery_required: bool,
) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "verb": "autoupdate",
        "mode": mode,
        "result": result,
        "reboot_pending": reboot_pending,
    });
    if stock && mode == "off" {
        entry["reason"] = "stock-unit".into();
    }
    if let Some(step) = failed_step.filter(|_| result == "failed") {
        entry["failed_step"] = step.into();
    }
    if recovery_required && result == "failed" {
        entry["recovery_required"] = true.into();
    }
    entry
}

fn verify_boot_baseline(
    runner: &dyn Runner,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> bool {
    match runner.run(core::BOOT_BASELINE, &["verify".into()], None, SHORT) {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let (reason, rc) = status_reason_rc("verify", out.status);
            log_fail_line_with_flags("verify", reason, &rc, true, stdout, stderr);
            log_child_streams("verify", &out.stdout, &out.stderr, stdout, stderr);
            false
        }
        Err(err) => {
            let reason = core_error_reason(&err);
            let rc = child_error_rc(&err);
            log_fail_line_with_flags("verify", &reason, rc, true, stdout, stderr);
            false
        }
    }
}

fn write_status_record(
    root: &Path,
    dir: &File,
    entry: &serde_json::Value,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> bool {
    let Some(time) = SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|v| v.as_secs()) else {
        log_fail_line("status", "clock-error", "none", stdout, stderr);
        return false;
    };
    let mut s = entry.clone();
    s["time"] = time.into();
    match status(dir, owner(root), &s) {
        Ok(()) => true,
        Err(err) => {
            log_non_child_failure("status", &err, stdout, stderr);
            false
        }
    }
}

fn run_with_logs(
    root: &Path,
    runner: &dyn Runner,
    dir: &File,
    stock: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> bool {
    let mut mode = "off";
    let mut result = "refused";
    let mut reboot_pending = false;
    let mut failed_step: Option<&'static str> = None;
    let mut recovery_required = false;

    match config(root) {
        Ok(selected) => {
            mode = selected;
            let scan_capture = ScanCapture { inner: runner, failed: RefCell::new(None) };
            match core::scan_gate(&scan_capture) {
                Ok(_) => {
                    result = "failed";
                    let mut update_quiesced = true;
                    let automatic: Vec<String> = ["--setopt=avalonos.skip_if_unavailable=0", "--setopt=sslverify=1", "--setopt=metadata_expire=never", "--setopt=cacheonly=metadata", "automatic", "--downloadupdates", "--installupdates"].iter().map(|s| (*s).to_owned()).collect();
                    let selection = crate::repository_arguments(&automatic);
                    let update_ok = match selection.map_err(|_| "repository selection failed".to_owned()).and_then(|args| repository_keys_trusted(runner, &args).map(|()| args)) {
                        Err(message) => {
                            failed_step = Some("update");
                            let reason = if message.starts_with("repository key not yet trusted:") { "untrusted_key" } else { "key-check-failed" };
                            log_fail_line("update", reason, "none", stdout, stderr);
                            log_both(&message, stdout, stderr);
                            false
                        }
                        Ok(selection) => {
                        let refresh = crate::metadata_refresh_args(&selection);
                        let ready = runner.run(core::DNF5, &refresh, None, LONG);
                        if !matches!(&ready, Ok(out) if crate::metadata_refresh_ok(out)) {
                            failed_step = Some("update");
                            if matches!(&ready, Err(CoreError::QuiescenceFailed)) { update_quiesced = false; }
                            log_fail_line("update", "metadata-refresh-refused", "none", stdout, stderr);
                            false
                        } else { match runner.run(
                        core::DNF5,
                        &automatic,
                        None,
                        LONG,
                    ) {
                        Ok(out) if out.status.success() && !crate::avalonos_repo_failed(&out.stdout, &out.stderr) => true,
                        Ok(out) if out.status.success() => {
                            failed_step = Some("update");
                            log_fail_line_with_flags("update", "avalonos-repository", "0", false, stdout, stderr);
                            false
                        }
                        Ok(out) => {
                            failed_step = Some("update");
                            log_child_status_failure("update", out.status, &out.stdout, &out.stderr, stdout, stderr);
                            false
                        }
                        Err(err) => {
                            failed_step = Some("update");
                            if matches!(err, CoreError::QuiescenceFailed) {
                                update_quiesced = false;
                            }
                            log_child_error_failure("update", &err, stdout, stderr);
                            false
                        }
                    } }
                    },
                    };
                    // SP 800-193 Detect/Recover: after any attempted dnf transaction
                    // (succeeded, failed, killed, or timed out), run the bounded
                    // boot-baseline verify check; never auto-accept or rebaseline.
                    // autorun executes all steps sequentially through `runner` and
                    // owns no other children, so subreaper `waitpid(-1)` == ECHILD
                    // plus an empty final scan is authoritative. Fail closed if
                    // quiescence could not be established within the deadline or an
                    // escaped setsid/process-group survivor was observed.
                    if !update_quiesced {
                        recovery_required = true;
                        log_fail_line_with_flags("verify", "quiescence-failed", "quiescence", true, stdout, stderr);
                    } else if !verify_boot_baseline(runner, stdout, stderr) {
                        recovery_required = true;
                        if failed_step.is_none() {
                            failed_step = Some("verify");
                        }
                    } else if update_ok {
                        match runner.run(core::DNF5, &["needs-restarting".into(), "-r".into()], None, SHORT) {
                            Ok(out) if out.status.code() == Some(0) => {
                                result = "ok";
                            }
                            Ok(out) if out.status.code() == Some(1) => {
                                reboot_pending = true;
                                result = "ok";
                            }
                            Ok(out) => {
                                failed_step = Some("needs-restarting");
                                log_child_status_failure("needs-restarting", out.status, &out.stdout, &out.stderr, stdout, stderr);
                            }
                            Err(err) => {
                                failed_step = Some("needs-restarting");
                                log_child_error_failure("needs-restarting", &err, stdout, stderr);
                            }
                        }
                    }
                }
                Err(err) => {
                    if let Some(captured) = scan_capture.failed.borrow().as_ref() {
                        log_captured_child_failure("scan", captured, stdout, stderr);
                    } else {
                        log_child_error_failure("scan", &err, stdout, stderr);
                    }
                }
            }
        }
        Err(err) => {
            log_non_child_failure("config", &err, stdout, stderr);
        }
    }

    // The automatic emitter does not guarantee a parseable transaction table.
    // Persist runtime status before durable history so a status-write failure
    // is never recorded as success in history.
    let status_entry = build_record(mode, result, reboot_pending, stock, failed_step, recovery_required);
    let mut saved = write_status_record(root, dir, &status_entry, stdout, stderr);
    if !saved {
        result = "failed";
        if failed_step.is_none() {
            failed_step = Some("status");
        }
    }
    let prev_result = result;
    let prev_failed_step = failed_step;
    let history_entry = build_record(mode, result, reboot_pending, stock, failed_step, recovery_required);
    let logged = match core::history_append(root, &history_entry) {
        Ok(()) => true,
        Err(err) => {
            result = "failed";
            if failed_step.is_none() {
                failed_step = Some("history");
            }
            log_non_child_failure("history", &err, stdout, stderr);
            false
        }
    };
    if saved && (result != prev_result || failed_step != prev_failed_step) {
        let updated_status = build_record(mode, result, reboot_pending, stock, failed_step, recovery_required);
        saved = write_status_record(root, dir, &updated_status, stdout, stderr);
    }
    let reason_field = if stock && mode == "off" && result == "refused" {
        Some("stock-unit")
    } else if result == "failed" {
        failed_step
    } else {
        None
    };
    let journal = match (reason_field, recovery_required && result == "failed") {
        (Some(r), true) => writeln!(stdout, "AVALONOS_AUTOUPDATE result={result} reason={r} mode={mode} reboot_pending={reboot_pending} recovery_required=1").is_ok(),
        (Some(r), false) => writeln!(stdout, "AVALONOS_AUTOUPDATE result={result} reason={r} mode={mode} reboot_pending={reboot_pending}").is_ok(),
        (None, _) => writeln!(stdout, "AVALONOS_AUTOUPDATE result={result} mode={mode} reboot_pending={reboot_pending}").is_ok(),
    };
    result == "ok" && logged && saved && journal
}

fn run(root: &Path, runner: &dyn Runner, dir: &File, stock: bool) -> bool {
    run_with_logs(root, runner, dir, stock, &mut io::stdout().lock(), &mut io::stderr().lock())
}

fn early_refusal_with(reason: &str, rc: &str, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    log_fail_line("config", reason, rc, stdout, stderr);
    let _ = writeln!(stdout, "AVALONOS_AUTOUPDATE result=refused mode=off reboot_pending=false");
    1
}

fn early_refusal(reason: &str, rc: &str) -> i32 {
    early_refusal_with(reason, rc, &mut io::stdout().lock(), &mut io::stderr().lock())
}

fn parse_args(args: &[std::ffi::OsString]) -> Option<(bool, bool)> {
    match args {
        [_] => Some((false, false)),
        [_, arg] if arg == "--manual-test" => Some((true, false)),
        [_, arg] if arg == "--stock-unit" => Some((false, true)),
        _ => None,
    }
}

pub fn entry() -> i32 {
    // Establish the private runner mask even when started by a stock unit.
    let _ = nix::sys::stat::umask(nix::sys::stat::Mode::S_IRWXG | nix::sys::stat::Mode::S_IRWXO);
    let args: Vec<_> = std::env::args_os().collect();
    let (manual, stock) = match parse_args(&args) {
        Some(args) => args,
        None => return early_refusal("invalid-args", "none"),
    };
    if nix::unistd::geteuid().as_raw() != 0 {
        return early_refusal("not-root", "none");
    }
    if !manual && std::env::var_os("INVOCATION_ID").is_none_or(|v| v.is_empty()) {
        return early_refusal("missing-invocation-id", "none");
    }
    let root = Path::new("/");
    let d = match runtime(root) {
        Ok(d) => d,
        Err(err) => return early_refusal(&core_error_reason(&err), non_child_error_rc(&err)),
    };
    let _guard = match core::HelperLock::acquire(root) {
        Ok(g) => g,
        Err(CoreError::Timeout) => return early_refusal("lock-timeout", "timeout"),
        Err(err) => return early_refusal(&core_error_reason(&err), non_child_error_rc(&err)),
    };
    if run(root, &core::SystemRunner, &d, stock) { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    struct Fake { calls: RefCell<Vec<String>>, scan: i32, update: i32, verify: i32, reboot: i32 }
    impl Runner for Fake {
        fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
            if program == core::DNF5 && !args.iter().any(|arg| arg == "needs-restarting") {
                assert!(args.iter().any(|arg| arg == "--setopt=avalonos.skip_if_unavailable=0"), "missing override: {args:?}");
            }
            self.calls.borrow_mut().push(format!("{program}:{}", args.join(" ")));
            if args.iter().any(|a| a == "makecache") {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] });
            }
            if args.iter().any(|a| a == crate::repo_keys::DUMP_ARG) {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: crate::repo_keys::BENIGN_DUMP.as_bytes().to_vec(), stderr: vec![] });
            }
            let rc = if program == core::SCAN { self.scan } else if program == core::BOOT_BASELINE { assert_eq!(timeout, SHORT); self.verify } else if args.iter().any(|a| a == "automatic") { assert_eq!(timeout, LONG); self.update } else { self.reboot };
            Ok(Output { status: ExitStatus::from_raw(rc << 8), stdout: vec![], stderr: vec![] })
        }
    }
    fn fake() -> Fake { Fake { calls: RefCell::new(vec![]), scan: 0, update: 0, verify: 0, reboot: 0 } }
    fn setup() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        for p in ["etc/dnf/automatic.conf.d", "usr/share/avalonos/autoupdate", "usr/share/dnf5/dnf5-plugins/automatic.conf.d", "run", "var/lib/avalonos"] { fs::create_dir_all(t.path().join(p)).unwrap(); }
        fs::write(t.path().join(SECURITY.trim_start_matches('/')), SECURITY_TEXT).unwrap();
        fs::write(t.path().join(ALL.trim_start_matches('/')), ALL_TEXT).unwrap();
        fs::write(t.path().join("usr/share/dnf5/dnf5-plugins/automatic.conf.d/50-avalonos.conf"), DIST_TEXT).unwrap();
        symlink(SECURITY, t.path().join("etc/dnf/automatic.conf.d").join(LINK)).unwrap();
        t
    }
    fn execute(t: &tempfile::TempDir, f: &Fake) -> (bool, serde_json::Value) {
        let d = runtime(t.path()).unwrap(); let ok = run(t.path(), f, &d, false);
        let s = fs::read(t.path().join("run/avalonos-autoupdate/status.json")).unwrap();
        (ok, serde_json::from_slice(&s).unwrap())
    }
    #[test] fn stock_unit_and_strict_arguments() {
        let args = |v: &[&str]| v.iter().map(|s| std::ffi::OsString::from(*s)).collect::<Vec<_>>();
        assert_eq!(parse_args(&args(&["runner", "--stock-unit"])), Some((false, true)));
        assert_eq!(parse_args(&args(&["runner"])), Some((false, false)));
        assert_eq!(parse_args(&args(&["runner", "--manual-test"])), Some((true, false)));
        for bad in [&["runner", "--bad"][..], &["runner", "--stock-unit", "--manual-test"][..]] { assert!(parse_args(&args(bad)).is_none()); }
        let t = setup(); let f = fake(); let d = runtime(t.path()).unwrap();
        fs::remove_file(t.path().join("etc/dnf/automatic.conf.d").join(LINK)).unwrap();
        assert!(!run(t.path(), &f, &d, true));
        let status: serde_json::Value = serde_json::from_slice(&fs::read(t.path().join("run/avalonos-autoupdate/status.json")).unwrap()).unwrap();
        assert_eq!(status["result"], "refused"); assert_eq!(status["reason"], "stock-unit"); assert!(f.calls.borrow().is_empty());
        let history = fs::read_to_string(t.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&history).unwrap()["reason"], "stock-unit");
        symlink(SECURITY, t.path().join("etc/dnf/automatic.conf.d").join(LINK)).unwrap();
        assert!(run(t.path(), &f, &d, true));
        assert_eq!(f.calls.borrow().len(), 6);
    }
    #[test] fn resolves_and_rejects_tampering() {
        let t = setup(); assert_eq!(config(t.path()).unwrap(), "security");
        let link = t.path().join("etc/dnf/automatic.conf.d").join(LINK);
        fs::remove_file(&link).unwrap(); symlink(ALL, &link).unwrap(); assert_eq!(config(t.path()).unwrap(), "all");
        fs::remove_file(&link).unwrap(); symlink("/tmp/bad", &link).unwrap(); assert!(config(t.path()).is_err());
        fs::remove_file(&link).unwrap(); symlink(ALL, &link).unwrap();
        fs::write(t.path().join("etc/dnf/automatic.conf"), "[commands]\nreboot=when-needed\n").unwrap(); assert!(config(t.path()).is_err());
        fs::remove_file(t.path().join("etc/dnf/automatic.conf")).unwrap();
        fs::write(t.path().join("etc/dnf/automatic.conf.d/other.conf"), "[commands]\nreboot_command=bad\n").unwrap(); assert!(config(t.path()).is_err());
    }
    #[test] fn scan_failure_stops_and_records_refusal() {
        let t = setup(); let mut f = fake(); f.scan = 2;
        let (ok, s) = execute(&t, &f); assert!(!ok); assert_eq!(s["result"], "refused"); assert_eq!(f.calls.borrow().len(), 1);
    }
    #[test] fn failed_update_and_baseline_are_recorded() {
        for baseline in [false, true] {
            let t = setup(); let mut f = fake(); if baseline { f.verify = 1; } else { f.update = 1; }
            let (ok, s) = execute(&t, &f); assert!(!ok); assert_eq!(s["result"], "failed");
            let h = fs::read_to_string(t.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap(); assert_eq!(serde_json::from_str::<serde_json::Value>(&h).unwrap()["result"], "failed");
        }
    }
    #[test] fn success_records_reboot_and_history() {
        let t = setup(); let mut f = fake(); f.scan = 1; f.reboot = 1;
        let (ok, s) = execute(&t, &f); assert!(ok); assert_eq!(s["result"], "ok"); assert_eq!(s["reboot_pending"], true);
        assert_eq!(fs::metadata(t.path().join("run/avalonos-autoupdate/status.json")).unwrap().mode() & 0o777, 0o644);
        let h = fs::read_to_string(t.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap(); assert_eq!(serde_json::from_str::<serde_json::Value>(&h).unwrap()["mode"], "security");
    }
    #[test] fn unknown_package_count_is_omitted() {
        let t = setup(); let f = fake();
        let (ok, s) = execute(&t, &f); assert!(ok); assert!(s.get("packages").is_none());
        let h = fs::read_to_string(t.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&h).unwrap().get("packages").is_none());
    }
    #[test] fn readable_status_and_private_shared_lock_coexist() {
        let t = setup();
        fs::create_dir(t.path().join("run/avalonos")).unwrap();
        fs::set_permissions(t.path().join("run/avalonos"), fs::Permissions::from_mode(0o700)).unwrap();
        let _lock = core::HelperLock::acquire(t.path()).unwrap();
        let d = runtime(t.path()).unwrap();
        status(&d, owner(t.path()), &serde_json::json!({"result":"ok"})).unwrap();
        assert_eq!(d.metadata().unwrap().mode() & 0o7777, 0o755);
        assert_eq!(fs::metadata(t.path().join("run/avalonos-autoupdate/status.json")).unwrap().mode() & 0o7777, 0o644);
    }
    #[test] fn strict_overrides_and_distribution() {
        assert_eq!(DIST_TEXT, "[base]\nuser_agent=avalonos-automatic\n\n[commands]\nreboot=never\n\n[emitters]\nemit_via=stdio\n");
        for text in ["[base]\nplugins=0", "[command]\nx=y", "[commands]\nunknown=yes", "[emitters]\nemit_via=email", "[commands]\nreboot=when-needed"] { assert!(overrides(text).is_err()); }
        assert!(overrides("[commands]\nreboot=never\n[emitters]\nemit_no_updates=yes").is_ok());
        let t = setup();
        fs::write(t.path().join("usr/share/dnf5/dnf5-plugins/automatic.conf.d/extra.conf"), "[base]\nplugins=0").unwrap();
        assert!(config(t.path()).is_err());
        fs::remove_file(t.path().join("usr/share/dnf5/dnf5-plugins/automatic.conf.d/extra.conf")).unwrap();
        fs::write(t.path().join("usr/share/dnf5/dnf5-plugins/automatic.conf.d/50-avalonos.conf"), "[base]\nplugins=0").unwrap();
        assert!(config(t.path()).is_err());
    }
    #[test] fn deprecated_automatic_conf_checked() {
        let t = setup();
        // Absent /etc/dnf/dnf5-plugins directory is allowed.
        assert_eq!(config(t.path()).unwrap(), "security");

        let plugins = t.path().join("etc/dnf/dnf5-plugins");
        let dep = plugins.join("automatic.conf");
        fs::create_dir(&plugins).unwrap();
        fs::set_permissions(&plugins, fs::Permissions::from_mode(0o755)).unwrap();
        // Present directory with absent automatic.conf is allowed.
        assert_eq!(config(t.path()).unwrap(), "security");

        // Safe allowlisted content with 0644 mode is allowed.
        fs::write(&dep, "[commands]\nreboot=never\n").unwrap();
        fs::set_permissions(&dep, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(config(t.path()).unwrap(), "security");

        // reboot != never is refused, logged, and never invokes dnf5.
        fs::write(&dep, "[commands]\nreboot=when-needed\n").unwrap();
        fs::set_permissions(&dep, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(config(t.path()).is_err());
        let f = fake();
        let (ok, s) = execute(&t, &f);
        assert!(!ok);
        assert_eq!(s["result"], "refused");
        assert!(f.calls.borrow().is_empty());

        // reboot_command, [base] user_agent, and non-allowlisted sections are refused.
        for bad in [
            "[commands]\nreboot_command=/sbin/reboot\n",
            "[base]\nuser_agent=manual\n",
            "[base]\nuser_agent=avalonos-automatic\n",
            "[other]\nkey=value\n",
        ] {
            fs::write(&dep, bad).unwrap();
            fs::set_permissions(&dep, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(config(t.path()).is_err(), "expected refusal for {bad:?}");
        }

        // Group-writable deprecated file is refused even with safe content.
        fs::write(&dep, "[commands]\nreboot=never\n").unwrap();
        fs::set_permissions(&dep, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(config(t.path()).is_err());

        // Symlink deprecated file is refused (O_NOFOLLOW).
        let target = t.path().join("etc/dnf/safe-target.conf");
        fs::write(&target, "[commands]\nreboot=never\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        fs::remove_file(&dep).unwrap();
        symlink(&target, &dep).unwrap();
        assert!(config(t.path()).is_err());

        // Group-writable or symlinked /etc/dnf/dnf5-plugins directory is refused.
        fs::remove_file(&dep).unwrap();
        fs::set_permissions(&plugins, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(config(t.path()).is_err());
        fs::remove_dir(&plugins).unwrap();
        let real_dir = t.path().join("etc/dnf/real-plugins");
        fs::create_dir(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&real_dir, &plugins).unwrap();
        assert!(config(t.path()).is_err());
    }

    enum StepOutcome {
        Exit { status: i32, stdout: Vec<u8>, stderr: Vec<u8> },
        Timeout,
        OutputLimit,
        QuiescenceFailed,
        SpawnNotFound,
    }
    impl StepOutcome {
        fn ok() -> Self { Self::Exit { status: 0, stdout: vec![], stderr: vec![] } }
        fn code(rc: i32, stdout: &[u8], stderr: &[u8]) -> Self {
            Self::Exit { status: rc << 8, stdout: stdout.to_vec(), stderr: stderr.to_vec() }
        }
        fn signal(sig: i32, stdout: &[u8], stderr: &[u8]) -> Self {
            Self::Exit { status: sig, stdout: stdout.to_vec(), stderr: stderr.to_vec() }
        }
        fn to_result(&self) -> Result<Output, CoreError> {
            match self {
                Self::Exit { status, stdout, stderr } => Ok(Output {
                    status: ExitStatus::from_raw(*status),
                    stdout: stdout.clone(),
                    stderr: stderr.clone(),
                }),
                Self::Timeout => Err(CoreError::Timeout),
                Self::OutputLimit => Err(CoreError::OutputLimit),
                Self::QuiescenceFailed => Err(CoreError::QuiescenceFailed),
                Self::SpawnNotFound => Err(CoreError::Io(io::Error::new(io::ErrorKind::NotFound, "missing"))),
            }
        }
    }
    struct Scripted {
        calls: RefCell<Vec<String>>,
        scan: StepOutcome,
        update: StepOutcome,
        verify: StepOutcome,
        reboot: StepOutcome,
    }
    impl Scripted {
        fn ok() -> Self {
            Self {
                calls: RefCell::new(vec![]),
                scan: StepOutcome::ok(),
                update: StepOutcome::ok(),
                verify: StepOutcome::ok(),
                reboot: StepOutcome::ok(),
            }
        }
    }
    impl Runner for Scripted {
        fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, timeout: Duration) -> Result<Output, CoreError> {
            if program == core::DNF5 && !args.iter().any(|arg| arg == "needs-restarting") {
                assert!(args.iter().any(|arg| arg == "--setopt=avalonos.skip_if_unavailable=0"), "missing override: {args:?}");
            }
            self.calls.borrow_mut().push(format!("{program}:{}", args.join(" ")));
            if args.iter().any(|a| a == "makecache") {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] });
            }
            if args.iter().any(|a| a == crate::repo_keys::DUMP_ARG) {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: crate::repo_keys::BENIGN_DUMP.as_bytes().to_vec(), stderr: vec![] });
            }
            if program == core::SCAN {
                self.scan.to_result()
            } else if program == core::BOOT_BASELINE {
                assert_eq!(timeout, SHORT);
                self.verify.to_result()
            } else if args.iter().any(|a| a == "automatic") {
                assert_eq!(timeout, LONG);
                self.update.to_result()
            } else {
                self.reboot.to_result()
            }
        }
    }
    fn run_captured(t: &tempfile::TempDir, runner: &dyn Runner, stock: bool) -> (bool, String, String) {
        let d = runtime(t.path()).unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let ok = run_with_logs(t.path(), runner, &d, stock, &mut out, &mut err);
        (ok, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }
    fn read_status(t: &tempfile::TempDir) -> serde_json::Value {
        serde_json::from_slice(&fs::read(t.path().join("run/avalonos-autoupdate/status.json")).unwrap()).unwrap()
    }
    fn read_history_last(t: &tempfile::TempDir) -> serde_json::Value {
        let h = fs::read_to_string(t.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        serde_json::from_str(h.lines().last().unwrap()).unwrap()
    }

    #[test] fn success_output_is_unchanged() {
        for reboot_rc in [0, 1] {
            let t = setup();
            let mut r = Scripted::ok();
            r.scan = StepOutcome::code(1, b"warn: noisy scan\n", b"scan stderr\n");
            r.update = StepOutcome::code(0, b"upgraded kernel\n", b"");
            r.verify = StepOutcome::code(0, b"baseline ok\n", b"");
            r.reboot = StepOutcome::code(reboot_rc, b"needs restart\n", b"");
            let (ok, out, err) = run_captured(&t, &r, false);
            assert!(ok);
            let expected = format!("AVALONOS_AUTOUPDATE result=ok mode=security reboot_pending={}\n", reboot_rc == 1);
            assert_eq!(out, expected);
            assert!(err.is_empty());
            let s = read_status(&t);
            assert_eq!(s["result"], "ok");
            assert!(s.get("failed_step").is_none());
            let h = read_history_last(&t);
            assert_eq!(h["result"], "ok");
            assert!(h.get("failed_step").is_none());
        }
    }

    #[test] fn config_refusal_logs_static_reason() {
        let t = setup();
        let link = t.path().join("etc/dnf/automatic.conf.d").join(LINK);
        fs::remove_file(&link).unwrap();
        symlink("/tmp/bad", &link).unwrap();
        let r = Scripted::ok();
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        assert!(r.calls.borrow().is_empty());
        let expected_fail = "AVALONOS_AUTOUPDATE_FAIL step=config reason=invalid-mode rc=none";
        assert_eq!(err, format!("{expected_fail}\n"));
        assert_eq!(out, format!("{expected_fail}\nAVALONOS_AUTOUPDATE result=refused mode=off reboot_pending=false\n"));
        let s = read_status(&t);
        assert_eq!(s["result"], "refused");
        assert!(s.get("failed_step").is_none());
        let h = read_history_last(&t);
        assert_eq!(h["result"], "refused");
        assert!(h.get("failed_step").is_none());

        fs::remove_file(&link).unwrap();
        symlink(SECURITY, &link).unwrap();
        fs::write(t.path().join("etc/dnf/automatic.conf"), "[commands]\nreboot=when-needed\n").unwrap();
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        assert_eq!(err, "AVALONOS_AUTOUPDATE_FAIL step=config reason=conflicting-config rc=none\n");
        assert!(out.contains("AVALONOS_AUTOUPDATE_FAIL step=config reason=conflicting-config rc=none\n"));
        assert!(out.ends_with("AVALONOS_AUTOUPDATE result=refused mode=off reboot_pending=false\n"));

        fs::remove_file(t.path().join("etc/dnf/automatic.conf")).unwrap();
        fs::remove_file(&link).unwrap();
        let (ok, out, err) = run_captured(&t, &r, true);
        assert!(!ok);
        assert_eq!(err, "AVALONOS_AUTOUPDATE_FAIL step=config reason=not-found rc=none\n");
        assert_eq!(out, "AVALONOS_AUTOUPDATE_FAIL step=config reason=not-found rc=none\nAVALONOS_AUTOUPDATE result=refused reason=stock-unit mode=off reboot_pending=false\n");
        let s = read_status(&t);
        assert_eq!(s["reason"], "stock-unit");
        assert!(s.get("failed_step").is_none());

        let mut eout = Vec::new();
        let mut eerr = Vec::new();
        assert_eq!(early_refusal_with("lock-timeout", "timeout", &mut eout, &mut eerr), 1);
        assert_eq!(String::from_utf8(eerr).unwrap(), "AVALONOS_AUTOUPDATE_FAIL step=config reason=lock-timeout rc=timeout\n");
        assert_eq!(
            String::from_utf8(eout).unwrap(),
            "AVALONOS_AUTOUPDATE_FAIL step=config reason=lock-timeout rc=timeout\nAVALONOS_AUTOUPDATE result=refused mode=off reboot_pending=false\n"
        );
    }

    #[test] fn scan_failure_logs_step_rc_and_child_output() {
        let t = setup();
        let mut r = Scripted::ok();
        r.scan = StepOutcome::code(2, b"FAIL: repo gpgcheck=0\n", b"scan aborted\n");
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        assert_eq!(r.calls.borrow().len(), 1);
        let expected_diag = concat!(
            "AVALONOS_AUTOUPDATE_FAIL step=scan reason=scan-failed rc=2\n",
            "AVALONOS_AUTOUPDATE_CHILD step=scan stream=stdout: FAIL: repo gpgcheck=0\n",
            "AVALONOS_AUTOUPDATE_CHILD step=scan stream=stderr: scan aborted\n",
        );
        assert_eq!(err, expected_diag);
        assert_eq!(out, format!("{expected_diag}AVALONOS_AUTOUPDATE result=refused mode=security reboot_pending=false\n"));
        assert_eq!(read_status(&t)["result"], "refused");
        assert!(read_status(&t).get("failed_step").is_none());
        assert!(read_history_last(&t).get("failed_step").is_none());

        let mut r_sig = Scripted::ok();
        r_sig.scan = StepOutcome::signal(9, b"", b"killed\n");
        let (ok, out, err) = run_captured(&t, &r_sig, false);
        assert!(!ok);
        assert_eq!(
            err,
            "AVALONOS_AUTOUPDATE_FAIL step=scan reason=signal rc=signal-9\nAVALONOS_AUTOUPDATE_CHILD step=scan stream=stderr: killed\n"
        );
        assert!(out.ends_with("AVALONOS_AUTOUPDATE result=refused mode=security reboot_pending=false\n"));

        let mut r_to = Scripted::ok();
        r_to.scan = StepOutcome::Timeout;
        let (ok, _out, err) = run_captured(&t, &r_to, false);
        assert!(!ok);
        assert_eq!(err, "AVALONOS_AUTOUPDATE_FAIL step=scan reason=timeout rc=timeout\n");
    }

    #[test] fn child_step_failures_log_and_record_failed_step() {
        for (step, rc) in [("update", 1), ("verify", 75), ("needs-restarting", 2)] {
            let t = setup();
            let mut r = Scripted::ok();
            let outcome = StepOutcome::code(rc, b"child out\n", b"child err\n");
            match step {
                "update" => r.update = outcome,
                "verify" => r.verify = outcome,
                "needs-restarting" => r.reboot = outcome,
                _ => unreachable!(),
            }
            let (ok, out, err) = run_captured(&t, &r, false);
            assert!(!ok);
            let rec = step == "verify";
            let rec_suffix = if rec { " recovery_required=1" } else { "" };
            let expected_diag = format!(
                "AVALONOS_AUTOUPDATE_FAIL step={step} reason=nonzero-exit rc={rc}{rec_suffix}\n\
                 AVALONOS_AUTOUPDATE_CHILD step={step} stream=stdout: child out\n\
                 AVALONOS_AUTOUPDATE_CHILD step={step} stream=stderr: child err\n"
            );
            assert_eq!(err, expected_diag);
            assert_eq!(
                out,
                format!("{expected_diag}AVALONOS_AUTOUPDATE result=failed reason={step} mode=security reboot_pending=false{rec_suffix}\n")
            );
            let s = read_status(&t);
            assert_eq!(s["result"], "failed");
            assert_eq!(s["failed_step"], step);
            assert_eq!(s.get("recovery_required").and_then(|v| v.as_bool()), rec.then_some(true));
            let h = read_history_last(&t);
            assert_eq!(h["result"], "failed");
            assert_eq!(h["failed_step"], step);
            assert_eq!(h.get("recovery_required").and_then(|v| v.as_bool()), rec.then_some(true));
        }

        let cases: [(&str, StepOutcome, &str, bool); 4] = [
            ("update", StepOutcome::Timeout, "AVALONOS_AUTOUPDATE_FAIL step=update reason=timeout rc=timeout\n", false),
            ("verify", StepOutcome::OutputLimit, "AVALONOS_AUTOUPDATE_FAIL step=verify reason=output-limit rc=output-limit recovery_required=1\n", true),
            ("needs-restarting", StepOutcome::SpawnNotFound, "AVALONOS_AUTOUPDATE_FAIL step=needs-restarting reason=not-found rc=spawn\n", false),
            ("verify", StepOutcome::signal(15, b"", b""), "AVALONOS_AUTOUPDATE_FAIL step=verify reason=signal rc=signal-15 recovery_required=1\n", true),
        ];
        for (step, outcome, expected_err, rec) in cases {
            let t = setup();
            let mut r = Scripted::ok();
            match step {
                "update" => r.update = outcome,
                "verify" => r.verify = outcome,
                "needs-restarting" => r.reboot = outcome,
                _ => unreachable!(),
            }
            let (ok, out, err) = run_captured(&t, &r, false);
            assert!(!ok);
            assert_eq!(err, expected_err);
            let rec_suffix = if rec { " recovery_required=1" } else { "" };
            assert_eq!(
                out,
                format!("{expected_err}AVALONOS_AUTOUPDATE result=failed reason={step} mode=security reboot_pending=false{rec_suffix}\n")
            );
            assert_eq!(read_status(&t)["failed_step"], step);
            assert_eq!(read_status(&t).get("recovery_required").and_then(|v| v.as_bool()), rec.then_some(true));
            assert_eq!(read_history_last(&t)["failed_step"], step);
            assert_eq!(read_history_last(&t).get("recovery_required").and_then(|v| v.as_bool()), rec.then_some(true));
        }
    }

    #[test] fn history_and_status_failures_log_and_record_failed_step() {
        let t = setup();
        fs::remove_dir_all(t.path().join("var/lib/avalonos")).unwrap();
        fs::write(t.path().join("var/lib/avalonos"), b"blocked").unwrap();
        let mut r = Scripted::ok();
        r.reboot = StepOutcome::code(1, b"", b"");
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        assert_eq!(err, "AVALONOS_AUTOUPDATE_FAIL step=history reason=unsafe-directory rc=none\n");
        assert_eq!(
            out,
            "AVALONOS_AUTOUPDATE_FAIL step=history reason=unsafe-directory rc=none\nAVALONOS_AUTOUPDATE result=failed reason=history mode=security reboot_pending=true\n"
        );
        let s = read_status(&t);
        assert_eq!(s["result"], "failed");
        assert_eq!(s["failed_step"], "history");
        assert_eq!(s["reboot_pending"], true);

        let t2 = setup();
        let d2 = runtime(t2.path()).unwrap();
        fs::create_dir(t2.path().join("run/avalonos-autoupdate/status.json")).unwrap();
        let r2 = Scripted::ok();
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        assert!(!run_with_logs(t2.path(), &r2, &d2, false, &mut out2, &mut err2));
        let err2 = String::from_utf8(err2).unwrap();
        let out2 = String::from_utf8(out2).unwrap();
        assert_eq!(err2, "AVALONOS_AUTOUPDATE_FAIL step=status reason=is-a-directory rc=none\n");
        assert_eq!(
            out2,
            "AVALONOS_AUTOUPDATE_FAIL step=status reason=is-a-directory rc=none\nAVALONOS_AUTOUPDATE result=failed reason=status mode=security reboot_pending=false\n"
        );
        let h2_text = fs::read_to_string(t2.path().join("var/lib/avalonos/software-center/history.jsonl")).unwrap();
        let h2_lines: Vec<&str> = h2_text.lines().collect();
        assert_eq!(h2_lines.len(), 1);
        let h2: serde_json::Value = serde_json::from_str(h2_lines[0]).unwrap();
        assert_eq!(h2["result"], "failed");
        assert_eq!(h2["failed_step"], "status");

        let t3 = setup();
        fs::remove_dir_all(t3.path().join("var/lib/avalonos")).unwrap();
        fs::write(t3.path().join("var/lib/avalonos"), b"blocked").unwrap();
        let mut r3 = Scripted::ok();
        r3.update = StepOutcome::code(1, b"", b"dnf failed\n");
        let (ok, out3, err3) = run_captured(&t3, &r3, false);
        assert!(!ok);
        assert!(err3.contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=nonzero-exit rc=1\n"));
        assert!(err3.contains("AVALONOS_AUTOUPDATE_FAIL step=history reason=unsafe-directory rc=none\n"));
        assert!(out3.ends_with("AVALONOS_AUTOUPDATE result=failed reason=update mode=security reboot_pending=false\n"));
        assert_eq!(read_status(&t3)["failed_step"], "update");

        let t4 = setup();
        let d4 = runtime(t4.path()).unwrap();
        fs::create_dir(t4.path().join("run/avalonos-autoupdate/status.json")).unwrap();
        let mut r4 = Scripted::ok();
        r4.verify = StepOutcome::code(75, b"", b"drift\n");
        let mut out4 = Vec::new();
        let mut err4 = Vec::new();
        assert!(!run_with_logs(t4.path(), &r4, &d4, false, &mut out4, &mut err4));
        let err4 = String::from_utf8(err4).unwrap();
        let out4 = String::from_utf8(out4).unwrap();
        assert!(err4.contains("AVALONOS_AUTOUPDATE_FAIL step=verify reason=nonzero-exit rc=75 recovery_required=1\n"));
        assert!(err4.contains("AVALONOS_AUTOUPDATE_FAIL step=status reason=is-a-directory rc=none\n"));
        assert!(out4.ends_with("AVALONOS_AUTOUPDATE result=failed reason=verify mode=security reboot_pending=false recovery_required=1\n"));
        let h4 = read_history_last(&t4);
        assert_eq!(h4["result"], "failed");
        assert_eq!(h4["failed_step"], "verify");
        assert_eq!(h4["recovery_required"], true);
    }

    #[test] fn child_output_is_tail_bounded_line_capped_and_sanitized() {
        let t = setup();
        let mut big_stdout = b"PREFIX_DROPPED\n".to_vec();
        big_stdout.extend(std::iter::repeat_n(b'x', 2500));
        big_stdout.extend_from_slice(b"TAIL_KEPT\n");
        let mut r = Scripted::ok();
        r.update = StepOutcome::code(1, &big_stdout, b"");
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        assert!(!out.contains("PREFIX_DROPPED"));
        assert!(out.contains("TAIL_KEPT"));
        let child_lines: Vec<&str> = err.lines().filter(|l| l.starts_with("AVALONOS_AUTOUPDATE_CHILD ")).collect();
        assert_eq!(child_lines.len(), 1);
        let payload = child_lines[0].strip_prefix("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: ").unwrap();
        assert!(payload.len() <= CHILD_TAIL_BYTES);
        assert!(payload.ends_with("TAIL_KEPT"));

        let many_err: Vec<u8> = (0..100).map(|i| format!("line-{i:03}\n")).collect::<String>().into_bytes();
        let mut r2 = Scripted::ok();
        r2.verify = StepOutcome::code(1, b"", &many_err);
        let (_ok, _out, err2) = run_captured(&t, &r2, false);
        let child2: Vec<&str> = err2.lines().filter(|l| l.starts_with("AVALONOS_AUTOUPDATE_CHILD ")).collect();
        assert_eq!(child2.len(), 64);
        assert_eq!(child2[0], "AVALONOS_AUTOUPDATE_CHILD step=verify stream=stderr: line-036");
        assert_eq!(child2[63], "AVALONOS_AUTOUPDATE_CHILD step=verify stream=stderr: line-099");

        let many_out: Vec<u8> = (0..80).map(|i| format!("out-{i:02}\n")).collect::<String>().into_bytes();
        let many_err2: Vec<u8> = (0..80).map(|i| format!("err-{i:02}\n")).collect::<String>().into_bytes();
        let mut r3 = Scripted::ok();
        r3.update = StepOutcome::code(1, &many_out, &many_err2);
        let (_ok, _out, err3) = run_captured(&t, &r3, false);
        let child3: Vec<&str> = err3.lines().filter(|l| l.starts_with("AVALONOS_AUTOUPDATE_CHILD ")).collect();
        assert_eq!(child3.len(), 64);
        assert_eq!(child3[0], "AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: out-48");
        assert_eq!(child3[31], "AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: out-79");
        assert_eq!(child3[32], "AVALONOS_AUTOUPDATE_CHILD step=update stream=stderr: err-48");
        assert_eq!(child3[63], "AVALONOS_AUTOUPDATE_CHILD step=update stream=stderr: err-79");

        let dirty = b"bad\x00\x07\x1b[31m\r\t\x7f\xc2\x85\xe2\x80\xa8\xe2\x80\xaeok\xff\n";
        let mut r4 = Scripted::ok();
        r4.update = StepOutcome::code(1, dirty, b"");
        let (_ok, _out, err4) = run_captured(&t, &r4, false);
        let child4: Vec<&str> = err4.lines().filter(|l| l.starts_with("AVALONOS_AUTOUPDATE_CHILD ")).collect();
        assert_eq!(child4.len(), 1);
        assert_eq!(
            child4[0],
            "AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: bad???[31m??????ok\u{fffd}"
        );
        assert!(!child4[0].chars().any(|c| c.is_control() || matches!(c as u32, 0x2028..=0x202e)));
    }

    #[test] fn child_output_redacts_secrets() {
        let t = setup();
        let url_cred = "aaaa:bbbb";
        let auth_val = "cccccccc";
        let proxy_val = "dddddddd";
        let pw_val = "eeeeeeee";
        let key_val = "ffffffff";
        let tok_val = "gggggggg";
        let pem_body_a = "hhhhhhhh";
        let pem_body_b = "iiiiiiii";
        let pem_begin = format!("{}BEGIN PRIVATE KEY{}", "-----", "-----");
        let pem_end = format!("{}END PRIVATE KEY{}", "-----", "-----");
        let stdout_data = format!(
            "GET https://{url_cred}@mirror.example.com/repo\n\
             {}: {} {auth_val}\n\
             {}: Basic {proxy_val}\n\
             {}={pw_val} {}=\"{key_val}\" url?{}={tok_val}&v=1\n\
             Importing OpenPGP key 0x12345678:\n\
             https://mirrors.fedoraproject.org/metalink?repo=fedora-44&arch=x86_64\n",
            "Authorization", "Bearer", "Proxy-Authorization", "proxy_password", "api_key", "token"
        );
        let mut stderr_data = format!("{pem_begin}\n{pem_body_a}\n").into_bytes();
        stderr_data.extend(std::iter::repeat_n(b'A', 2000));
        stderr_data.extend_from_slice(format!("\n{pem_body_b}\n{pem_end}\nvisible error\n").as_bytes());
        let mut r = Scripted::ok();
        r.update = StepOutcome::code(1, stdout_data.as_bytes(), &stderr_data);
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        for val in ["bbbb", auth_val, proxy_val, pw_val, key_val, tok_val, pem_body_a, pem_body_b, "AAAA"] {
            assert!(!out.contains(val), "stdout leaked redacted value {val}");
            assert!(!err.contains(val), "stderr leaked redacted value {val}");
        }
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: GET https://[REDACTED]@mirror.example.com/repo\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: Authorization: [REDACTED]\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: Proxy-Authorization: [REDACTED]\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: proxy_password=[REDACTED] api_key=[REDACTED] url?token=[REDACTED]&v=1\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: Importing OpenPGP key 0x12345678:\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: https://mirrors.fedoraproject.org/metalink?repo=fedora-44&arch=x86_64\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stderr: [REDACTED]\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stderr: visible error\n"));
    }

    #[test] fn child_output_redacts_userinfo_delimiters_and_truncated_markers() {
        let t = setup();
        let semi_comma = "bb;cc,dd";
        let quote_paren = "b'b)c;d,e";
        let adj_cred = "ee;ff";
        let split_url_secret = "jjjjjjjj";
        let split_pw = "zzzzzzzz";
        let split_tok = "tttttttt";
        let pem_body = "kkkkkkkk";
        let pem_begin = format!("{}BEGIN PRIVATE KEY{}", "-----", "-----");
        let pem_trunc_right = format!("{}BEGIN RSA PRIVATE", "-----");
        let pem_trunc_left = format!("GIN PRIVATE KEY{}", "-----");

        let stdout_data = format!(
            "GET https://aaaa:{semi_comma}@mirror.example.com/repo\n\
             GET https://aa;bb,cc@mirror.example.com/repo\n\
             ('https://aaaa:{quote_paren}@mirror.example.com/repo')\n\
             https://ok.example.com,https://aaaa:{adj_cred}@mirror.example.com/repo\n\
             //aaaa:{semi_comma}@mirror.example.com/repo\n\
             aaaa:{semi_comma}@mirror.example.com/repo\n"
        );
        let mut stderr_data = format!("{pem_begin}\n").into_bytes();
        stderr_data.extend(std::iter::repeat_n(b'K', 2500));
        stderr_data.extend_from_slice(format!("\n{pem_body}\n").as_bytes());
        let mut r = Scripted::ok();
        r.update = StepOutcome::code(1, stdout_data.as_bytes(), &stderr_data);
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        for leaked in [semi_comma, quote_paren, adj_cred, "aa;bb,cc", pem_body, "KKKK"] {
            assert!(!out.contains(leaked), "stdout leaked {leaked}");
            assert!(!err.contains(leaked), "stderr leaked {leaked}");
        }
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: GET https://[REDACTED]@mirror.example.com/repo\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: ('https://[REDACTED]@mirror.example.com/repo')\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: https://ok.example.com,https://[REDACTED]@mirror.example.com/repo\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: //[REDACTED]@mirror.example.com/repo\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: [REDACTED]@mirror.example.com/repo\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stderr: [REDACTED]\n"));

        // Redaction must happen before the 2048-byte tail cut so split schemes,
        // secret field names, and long values cannot leak.
        let mut split_url_line = format!("https://aaaa:{split_url_secret}@mirror.example.com/repo ").into_bytes();
        split_url_line.extend(std::iter::repeat_n(b'x', 2015));
        split_url_line.push(b'\n');
        let split_url_lines = prepare_child_lines(&split_url_line);
        assert_eq!(split_url_lines.len(), 1);
        assert!(!split_url_lines[0].contains("jjjj"));
        assert!(split_url_lines[0].contains("@mirror.example.com/repo "));
        assert!(split_url_lines[0].len() <= CHILD_TAIL_BYTES);

        let mut long_pw_line = format!("{}=", "password").into_bytes();
        long_pw_line.extend(std::iter::repeat_n(b'z', 2500));
        long_pw_line.extend_from_slice(split_pw.as_bytes());
        let long_pw_lines = prepare_child_lines(&long_pw_line);
        assert_eq!(long_pw_lines, vec!["password=[REDACTED]"]);

        let mut long_hdr_line = format!("{}: {} ", "Authorization", "Bearer").into_bytes();
        long_hdr_line.extend(std::iter::repeat_n(b't', 2500));
        long_hdr_line.extend_from_slice(split_tok.as_bytes());
        let long_hdr_lines = prepare_child_lines(&long_hdr_line);
        assert_eq!(long_hdr_lines, vec!["Authorization: [REDACTED]"]);

        // Truncated right and left private-key markers without an end marker.
        let trunc_right = format!("{pem_trunc_right}\n{pem_body}\n");
        let trunc_right_lines = prepare_child_lines(trunc_right.as_bytes());
        assert_eq!(trunc_right_lines, vec!["[REDACTED]"]);

        let trunc_left = format!("prior_secret\n{pem_trunc_left}\n{pem_body}\n");
        let trunc_left_lines = prepare_child_lines(trunc_left.as_bytes());
        assert_eq!(trunc_left_lines, vec!["[REDACTED]"]);

        // ScanCapture must also redact before tail truncation.
        let mut r_scan = Scripted::ok();
        r_scan.scan = StepOutcome::code(2, stdout_data.as_bytes(), &stderr_data);
        let (ok_scan, out_scan, err_scan) = run_captured(&t, &r_scan, false);
        assert!(!ok_scan);
        for leaked in [semi_comma, quote_paren, adj_cred, pem_body, "KKKK"] {
            assert!(!out_scan.contains(leaked), "scan stdout leaked {leaked}");
            assert!(!err_scan.contains(leaked), "scan stderr leaked {leaked}");
        }
        assert!(err_scan.contains("AVALONOS_AUTOUPDATE_CHILD step=scan stream=stderr: [REDACTED]\n"));

        // Multi-byte UTF-8 boundary slicing stays valid and drops earlier lines.
        let mut utf8_stream = b"EARLY_LINE\n".to_vec();
        for _ in 0..700 {
            utf8_stream.extend_from_slice("é".as_bytes());
            utf8_stream.extend_from_slice("€".as_bytes());
        }
        utf8_stream.extend_from_slice(b"END\n");
        let utf8_lines = prepare_child_lines(&utf8_stream);
        assert_eq!(utf8_lines.len(), 1);
        assert!(utf8_lines[0].len() <= CHILD_TAIL_BYTES);
        assert!(utf8_lines[0].ends_with("END"));
        assert!(!utf8_lines[0].contains("EARLY_LINE"));

        // Over-cap stream drops the fragment fail-closed.
        let oversized = vec![b'a'; CHILD_REDACT_MAX_BYTES + 1];
        assert!(prepare_child_lines(&oversized).is_empty());
    }

    #[test] fn failure_logging_survives_broken_pipe() {
        struct BrokenWriter;
        impl Write for BrokenWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
            }
            fn flush(&mut self) -> io::Result<()> { Ok(()) }
        }
        let t = setup();
        let d = runtime(t.path()).unwrap();
        let mut r = Scripted::ok();
        r.update = StepOutcome::code(1, b"out\n", b"err\n");
        let mut err = Vec::new();
        assert!(!run_with_logs(t.path(), &r, &d, false, &mut BrokenWriter, &mut err));
        assert!(String::from_utf8(err).unwrap().contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=nonzero-exit rc=1\n"));

        let mut out = Vec::new();
        assert!(!run_with_logs(t.path(), &r, &d, false, &mut out, &mut BrokenWriter));
        assert!(String::from_utf8(out).unwrap().contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=nonzero-exit rc=1\n"));
    }

    #[test] fn failed_transaction_runs_bounded_verify_and_signals_recovery() {
        // Case 1: dnf rc != 0 and boot-baseline verify fails -> recovery_required=true, never auto-accept.
        let t = setup();
        let mut r = Scripted::ok();
        r.update = StepOutcome::code(1, b"rpm failed\n", b"transaction aborted\n");
        r.verify = StepOutcome::code(75, b"", b"baseline drift\n");
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        let calls = r.calls.borrow().clone();
        assert_eq!(
            calls,
            vec![
                format!("{}:", core::SCAN),
                format!("{}:--assumeno --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --dump-repo-config=*", core::DNF5),
                format!("{}:--assumeno --refresh --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 makecache", core::DNF5),
                format!("{}:--setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --setopt=metadata_expire=never --setopt=cacheonly=metadata automatic --downloadupdates --installupdates", core::DNF5),
                format!("{}:verify", core::BOOT_BASELINE),
            ]
        );
        assert!(!calls.iter().any(|c| c.contains("accept") || c.contains("rebaseline")));
        assert!(err.contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=nonzero-exit rc=1\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_FAIL step=verify reason=nonzero-exit rc=75 recovery_required=1\n"));
        assert!(out.contains("AVALONOS_AUTOUPDATE_FAIL step=verify reason=nonzero-exit rc=75 recovery_required=1\n"));
        assert!(out.ends_with("AVALONOS_AUTOUPDATE result=failed reason=update mode=security reboot_pending=false recovery_required=1\n"));
        let s = read_status(&t);
        assert_eq!(s["result"], "failed");
        assert_eq!(s["failed_step"], "update");
        assert_eq!(s["recovery_required"], true);
        let h = read_history_last(&t);
        assert_eq!(h["result"], "failed");
        assert_eq!(h["failed_step"], "update");
        assert_eq!(h["recovery_required"], true);

        // Case 2: dnf killed by signal and verify fails / cannot run (spawn error or timeout).
        for (verify_outcome, expected_verify_line) in [
            (
                StepOutcome::signal(9, b"", b""),
                "AVALONOS_AUTOUPDATE_FAIL step=verify reason=signal rc=signal-9 recovery_required=1\n",
            ),
            (
                StepOutcome::SpawnNotFound,
                "AVALONOS_AUTOUPDATE_FAIL step=verify reason=not-found rc=spawn recovery_required=1\n",
            ),
            (
                StepOutcome::Timeout,
                "AVALONOS_AUTOUPDATE_FAIL step=verify reason=timeout rc=timeout recovery_required=1\n",
            ),
        ] {
            let t2 = setup();
            let mut r2 = Scripted::ok();
            r2.update = StepOutcome::signal(9, b"", b"killed mid-kernel\n");
            r2.verify = verify_outcome;
            let (ok2, out2, err2) = run_captured(&t2, &r2, false);
            assert!(!ok2);
            assert_eq!(
                *r2.calls.borrow(),
                vec![
                    format!("{}:", core::SCAN),
                    format!("{}:--assumeno --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --dump-repo-config=*", core::DNF5),
                    format!("{}:--assumeno --refresh --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 makecache", core::DNF5),
                format!("{}:--setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --setopt=metadata_expire=never --setopt=cacheonly=metadata automatic --downloadupdates --installupdates", core::DNF5),
                    format!("{}:verify", core::BOOT_BASELINE),
                ]
            );
            assert!(err2.contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=signal rc=signal-9\n"));
            assert!(err2.contains(expected_verify_line));
            assert!(out2.contains(expected_verify_line));
            assert!(out2.ends_with("AVALONOS_AUTOUPDATE result=failed reason=update mode=security reboot_pending=false recovery_required=1\n"));
            assert_eq!(read_status(&t2)["recovery_required"], true);
            assert_eq!(read_status(&t2)["failed_step"], "update");
            assert_eq!(read_history_last(&t2)["recovery_required"], true);
            assert_eq!(read_history_last(&t2)["failed_step"], "update");
        }

        // Case 3: dnf timed out and verify fails -> recovery_required=true.
        let t3 = setup();
        let mut r3 = Scripted::ok();
        r3.update = StepOutcome::Timeout;
        r3.verify = StepOutcome::code(1, b"", b"verify mismatch\n");
        let (ok3, out3, err3) = run_captured(&t3, &r3, false);
        assert!(!ok3);
        assert_eq!(r3.calls.borrow().len(), 5);
        assert!(err3.contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=timeout rc=timeout\n"));
        assert!(err3.contains("AVALONOS_AUTOUPDATE_FAIL step=verify reason=nonzero-exit rc=1 recovery_required=1\n"));
        assert!(out3.contains("AVALONOS_AUTOUPDATE_FAIL step=verify reason=nonzero-exit rc=1 recovery_required=1\n"));
        assert_eq!(read_status(&t3)["recovery_required"], true);
        assert_eq!(read_history_last(&t3)["recovery_required"], true);

        // Case 4: dnf fails (rc!=0, killed, timed out) but verify succeeds -> no recovery_required flag, no needs-restarting.
        for update_outcome in [
            StepOutcome::code(1, b"", b"dnf err\n"),
            StepOutcome::signal(9, b"", b"killed\n"),
            StepOutcome::Timeout,
        ] {
            let t4 = setup();
            let mut r4 = Scripted::ok();
            r4.update = update_outcome;
            r4.verify = StepOutcome::ok();
            let (ok4, out4, err4) = run_captured(&t4, &r4, false);
            assert!(!ok4);
            assert_eq!(
                *r4.calls.borrow(),
                vec![
                    format!("{}:", core::SCAN),
                    format!("{}:--assumeno --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --dump-repo-config=*", core::DNF5),
                    format!("{}:--assumeno --refresh --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 makecache", core::DNF5),
                format!("{}:--setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --setopt=metadata_expire=never --setopt=cacheonly=metadata automatic --downloadupdates --installupdates", core::DNF5),
                    format!("{}:verify", core::BOOT_BASELINE),
                ]
            );
            assert!(!err4.contains("recovery_required"));
            assert!(!out4.contains("recovery_required"));
            let s4 = read_status(&t4);
            assert_eq!(s4["result"], "failed");
            assert_eq!(s4["failed_step"], "update");
            assert!(s4.get("recovery_required").is_none());
            let h4 = read_history_last(&t4);
            assert_eq!(h4["result"], "failed");
            assert_eq!(h4["failed_step"], "update");
            assert!(h4.get("recovery_required").is_none());
        }
    }

    #[test] fn child_output_redacts_client_tls_usernames_url_tokens_and_cli_user_flags() {
        let key_path = "/etc/pki/tls/private/repo-mmmmmmmm.key";
        let cert_path = "/etc/pki/tls/certs/repo-nnnnnnnn.crt";
        let proxy_u = "proxyuser-oooooooo";
        let plain_u = "plainuser-pppppppp";
        let path_tok = "pathtok-qqqqqqqq";
        let access_tok = "acctok-rrrrrrrr";
        let sig_val = "sigval-ssssssss+abc/def==";
        let long_u = "cliuser-tttttttt";
        let long_p = "clipass-uuuuuuuu";
        let short_u = "shuser-vvvvvvvv";
        let short_p = "shpass-wwwwwwww";
        let at_p = "atpass-xxxxxxxx@tail";

        let line_bundle = format!(
            "sslclientkey={key_path} sslclientcert=\"{cert_path}\" --setopt=repo.sslclientkey={key_path}\n\
             proxy_username={proxy_u} username='{plain_u}' --proxy-username {proxy_u}\n\
             GET https://mirror.example.com/token/{path_tok}/repodata/repomd.xml?access_token={access_tok}&sig={sig_val}&repo=fedora-44\n\
             GET /Token/{path_tok}/pkg.rpm?repo=fedora-44&sig={sig_val}#frag\n\
             curl --user {long_u}:{long_p} --user={long_u}:{long_p} --proxy-user {long_u}:{long_p} https://mirror.example.com\n\
             curl -u {short_u}:{short_p} -u={short_u}:{short_p} -u '{short_u}:{at_p}' -U {short_u}:{short_p} https://mirror.example.com\n\
             diff -u file1 file2\n\
             https://mirrors.fedoraproject.org/metalink?repo=fedora-44&arch=x86_64\n"
        );
        let t = setup();
        let mut r = Scripted::ok();
        r.update = StepOutcome::code(1, line_bundle.as_bytes(), b"");
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        for secret in [
            "mmmmmmmm", "nnnnnnnn", "oooooooo", "pppppppp", "qqqqqqqq",
            "rrrrrrrr", "ssssssss", "tttttttt", "uuuuuuuu", "vvvvvvvv",
            "wwwwwwww", "xxxxxxxx", "@tail",
        ] {
            assert!(!out.contains(secret), "stdout leaked {secret}");
            assert!(!err.contains(secret), "stderr leaked {secret}");
        }
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: sslclientkey=[REDACTED] sslclientcert=[REDACTED] --setopt=repo.sslclientkey=[REDACTED]\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: proxy_username=[REDACTED] username=[REDACTED] --proxy-username [REDACTED]\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: GET https://mirror.example.com/token/[REDACTED]/repodata/repomd.xml?access_token=[REDACTED]&sig=[REDACTED]&repo=fedora-44\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: GET /Token/[REDACTED]/pkg.rpm?repo=fedora-44&sig=[REDACTED]#frag\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: curl --user [REDACTED] --user=[REDACTED] --proxy-user [REDACTED] https://mirror.example.com\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: curl -u [REDACTED] -u=[REDACTED] -u [REDACTED] -U [REDACTED] https://mirror.example.com\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: diff -u file1 file2\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: https://mirrors.fedoraproject.org/metalink?repo=fedora-44&arch=x86_64\n"));

        // Redact before 2048-byte tail truncation for every P-L64 pattern.
        let pad: String = std::iter::repeat_n('y', 2500).collect();
        let trunc_cases = [
            (format!("sslclientkey=/etc/pki/{pad}TAILKEY\n"), "TAILKEY", "sslclientkey=[REDACTED]"),
            (format!("sslclientcert=/etc/pki/{pad}TAILCERT\n"), "TAILCERT", "sslclientcert=[REDACTED]"),
            (format!("proxy_username={pad}TAILPUSER\n"), "TAILPUSER", "proxy_username=[REDACTED]"),
            (format!("username={pad}TAILUSER\n"), "TAILUSER", "username=[REDACTED]"),
            (format!("https://mirror.example.com/token/{pad}TAILPTOK/repomd.xml\n"), "TAILPTOK", "/token/[REDACTED]/repomd.xml"),
            (format!("https://mirror.example.com/repo?access_token={pad}TAILATOK&v=1\n"), "TAILATOK", "?access_token=[REDACTED]&v=1"),
            (format!("https://mirror.example.com/repo?sig={pad}TAILSIG&v=1\n"), "TAILSIG", "?sig=[REDACTED]&v=1"),
            (format!("curl --user u:{pad}TAILLONG https://mirror.example.com\n"), "TAILLONG", "curl --user [REDACTED] https://mirror.example.com"),
            (format!("curl -u u:{pad}TAILSHORT https://mirror.example.com\n"), "TAILSHORT", "curl -u [REDACTED] https://mirror.example.com"),
        ];
        for (raw, leaked, expected_substr) in trunc_cases {
            let lines = prepare_child_lines(raw.as_bytes());
            assert_eq!(lines.len(), 1, "expected one line for {expected_substr}");
            assert!(!lines[0].contains(leaked), "truncated line leaked {leaked}: {}", lines[0]);
            assert!(!lines[0].contains("yyyy"), "truncated line leaked padded value: {}", lines[0]);
            assert!(lines[0].contains(expected_substr), "expected {expected_substr} in {}", lines[0]);
            assert!(lines[0].len() <= CHILD_TAIL_BYTES);
        }
    }

    #[test] fn child_output_redacts_comma_and_semicolon_in_url_and_kv() {
        let line_bundle = concat!(
            "GET https://mirror.example.com/token/aa11,bb22\n",
            "GET https://mirror.example.com/token/cc33;dd44\n",
            "GET https://mirror.example.com/token/ee55,ff66;gg77/repodata/repomd.xml\n",
            "GET \"https://mirror.example.com/token/hh88,ii99;jj00\"\n",
            "GET 'https://mirror.example.com/token/,kk11;ll22?repo=fedora-44'\n",
            "GET https://mirror.example.com/token/mm33,nn44#frag\n",
            "GET https://mirror.example.com/token/oo55)pp66/pkg.rpm\n",
            "GET https://mirror.example.com/repo?sig=qq77,rr88\n",
            "GET https://mirror.example.com/repo?sig=ss99;tt00\n",
            "GET https://mirror.example.com/repo?sig=uu11,vv22;ww33&repo=fedora-44\n",
            "GET https://mirror.example.com/repo?access_token=xx44,yy55;zz66&token=ab12;cd34,ef56#frag\n",
            "GET \"https://mirror.example.com/repo?sig=;gh78,ij90\"\n",
            "GET https://mirror.example.com/repo?my.token=kl12,mn34;op56#frag\n",
            "GET https://mirror.example.com/repo?sig=qr78)st90&repo=fedora-44\n",
            "password=uv12,wx34;yz56 api_key=aa99;bb88,cc77 token=,dd66;ee55\n",
            "Bearer ff44,gg33;hh22\n",
            "password=ii11#jj00\n",
            "https://mirrors.fedoraproject.org/metalink?repo=fedora-44&arch=x86_64\n",
        );
        let t = setup();
        let mut r = Scripted::ok();
        r.update = StepOutcome::code(1, line_bundle.as_bytes(), b"");
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        for leaked in [
            "aa11", "bb22", "cc33", "dd44", "ee55", "ff66", "gg77", "hh88", "ii99", "jj00",
            "kk11", "ll22", "mm33", "nn44", "oo55", "pp66", "qq77", "rr88", "ss99", "tt00",
            "uu11", "vv22", "ww33", "xx44", "yy55", "zz66", "ab12", "cd34", "ef56", "gh78",
            "ij90", "kl12", "mn34", "op56", "qr78", "st90", "uv12", "wx34", "yz56", "aa99",
            "bb88", "cc77", "dd66", "ee55", "ff44", "gg33", "hh22", "ii11", "jj00",
        ] {
            assert!(!out.contains(leaked), "stdout leaked {leaked}: {out}");
            assert!(!err.contains(leaked), "stderr leaked {leaked}: {err}");
        }
        for expected in [
            "GET https://mirror.example.com/token/[REDACTED]\n",
            "GET https://mirror.example.com/token/[REDACTED]/repodata/repomd.xml\n",
            "GET \"https://mirror.example.com/token/[REDACTED]\"\n",
            "GET 'https://mirror.example.com/token/[REDACTED]?repo=fedora-44'\n",
            "GET https://mirror.example.com/token/[REDACTED]#frag\n",
            "GET https://mirror.example.com/token/[REDACTED]/pkg.rpm\n",
            "GET https://mirror.example.com/repo?sig=[REDACTED]\n",
            "GET https://mirror.example.com/repo?sig=[REDACTED]&repo=fedora-44\n",
            "GET https://mirror.example.com/repo?access_token=[REDACTED]&token=[REDACTED]#frag\n",
            "GET \"https://mirror.example.com/repo?sig=[REDACTED]\"\n",
            "GET https://mirror.example.com/repo?my.token=[REDACTED]#frag\n",
            "password=[REDACTED] api_key=[REDACTED] token=[REDACTED]\n",
            "Bearer [REDACTED]\n",
            "password=[REDACTED]\n",
            "https://mirrors.fedoraproject.org/metalink?repo=fedora-44&arch=x86_64\n",
        ] {
            assert!(
                err.contains(&format!("AVALONOS_AUTOUPDATE_CHILD step=update stream=stdout: {expected}")),
                "missing expected redacted line {expected:?} in:\n{err}"
            );
        }

        let pad: String = std::iter::repeat_n('p', 2500).collect();
        for (raw, leaked, expected_substr) in [
            (
                format!("https://mirror.example.com/token/{pad},TAILCOMMA;TAILSEMI/repomd.xml\n"),
                "TAILSEMI",
                "/token/[REDACTED]/repomd.xml",
            ),
            (
                format!("https://mirror.example.com/repo?sig={pad},TAILQS;TAILQ2&v=1\n"),
                "TAILQ2",
                "?sig=[REDACTED]&v=1",
            ),
            (
                format!("https://mirror.example.com/repo?access_token={pad};TAILAT,TAILAT2#frag\n"),
                "TAILAT2",
                "?access_token=[REDACTED]#frag",
            ),
        ] {
            let lines = prepare_child_lines(raw.as_bytes());
            assert_eq!(lines.len(), 1);
            assert!(!lines[0].contains(leaked), "truncated line leaked {leaked}: {}", lines[0]);
            assert!(!lines[0].contains("pppp"), "truncated line leaked pad: {}", lines[0]);
            assert!(lines[0].contains(expected_substr), "expected {expected_substr} in {}", lines[0]);
            assert!(lines[0].len() <= CHILD_TAIL_BYTES);
        }
    }

    #[test] fn unquiesced_transaction_fails_closed_with_recovery_required() {
        let t = setup();
        let mut r = Scripted::ok();
        r.update = StepOutcome::QuiescenceFailed;
        r.verify = StepOutcome::ok();
        let (ok, out, err) = run_captured(&t, &r, false);
        assert!(!ok);
        assert_eq!(
            *r.calls.borrow(),
            vec![
                format!("{}:", core::SCAN),
                format!("{}:--assumeno --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --dump-repo-config=*", core::DNF5),
                format!("{}:--assumeno --refresh --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 makecache", core::DNF5),
                format!("{}:--setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --setopt=metadata_expire=never --setopt=cacheonly=metadata automatic --downloadupdates --installupdates", core::DNF5),
            ]
        );
        assert!(err.contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=quiescence-failed rc=quiescence\n"));
        assert!(err.contains("AVALONOS_AUTOUPDATE_FAIL step=verify reason=quiescence-failed rc=quiescence recovery_required=1\n"));
        assert!(out.ends_with("AVALONOS_AUTOUPDATE result=failed reason=update mode=security reboot_pending=false recovery_required=1\n"));
        let s = read_status(&t);
        assert_eq!(s["result"], "failed");
        assert_eq!(s["failed_step"], "update");
        assert_eq!(s["recovery_required"], true);
        let h = read_history_last(&t);
        assert_eq!(h["result"], "failed");
        assert_eq!(h["failed_step"], "update");
        assert_eq!(h["recovery_required"], true);

        let t2 = setup();
        let mut r2 = Scripted::ok();
        r2.verify = StepOutcome::QuiescenceFailed;
        let (ok2, out2, err2) = run_captured(&t2, &r2, false);
        assert!(!ok2);
        assert_eq!(r2.calls.borrow().len(), 5);
        assert!(err2.contains("AVALONOS_AUTOUPDATE_FAIL step=verify reason=quiescence-failed rc=quiescence recovery_required=1\n"));
        assert!(out2.ends_with("AVALONOS_AUTOUPDATE result=failed reason=verify mode=security reboot_pending=false recovery_required=1\n"));
        assert_eq!(read_status(&t2)["failed_step"], "verify");
        assert_eq!(read_status(&t2)["recovery_required"], true);
        assert_eq!(read_history_last(&t2)["failed_step"], "verify");
        assert_eq!(read_history_last(&t2)["recovery_required"], true);
    }

    #[test] fn subprocess_transaction_quiesces_delayed_writer_before_verify() {
        struct SubprocessRunner {
            calls: RefCell<Vec<String>>,
            script: String,
            timeout: Duration,
            ready: std::path::PathBuf,
            boot_file: std::path::PathBuf,
            pid_file: std::path::PathBuf,
        }
        impl Runner for SubprocessRunner {
            fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                self.calls.borrow_mut().push(format!("{program}:{}", args.join(" ")));
                if args.iter().any(|a| a == "makecache") {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] });
            }
            if args.iter().any(|a| a == crate::repo_keys::DUMP_ARG) {
                    return Ok(Output { status: ExitStatus::from_raw(0), stdout: crate::repo_keys::BENIGN_DUMP.as_bytes().to_vec(), stderr: vec![] });
                }
                if program == core::SCAN {
                    Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
                } else if program == core::DNF5 && args.iter().any(|a| a == "automatic") {
                    let sh_args = vec![
                        "-c".into(),
                        self.script.clone(),
                        "_".into(),
                        self.ready.to_string_lossy().into_owned(),
                        self.boot_file.to_string_lossy().into_owned(),
                        self.pid_file.to_string_lossy().into_owned(),
                    ];
                    core::run_command_for_test(
                        std::ffi::OsStr::new("/bin/sh"),
                        &sh_args,
                        None,
                        self.timeout,
                        Duration::from_secs(5),
                    )
                } else if program == core::BOOT_BASELINE {
                    assert!(self.ready.exists(), "delayed writer never started before verify");
                    let gpid: i32 = fs::read_to_string(&self.pid_file).unwrap().trim().parse().unwrap();
                    assert_eq!(
                        nix::sys::signal::kill(nix::unistd::Pid::from_raw(gpid), None::<nix::sys::signal::Signal>),
                        Err(nix::errno::Errno::ESRCH),
                        "delayed writer survived into boot-baseline verify"
                    );
                    assert!(!self.boot_file.exists(), "delayed writer modified boot file before verify");
                    Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
                } else {
                    panic!("unexpected command {program}:{args:?}");
                }
            }
        }

        let cases = [
            (
                r#"PATH=/usr/bin:/bin
(
    : > "$1"
    sleep 1
    printf 'corrupt\n' > "$2"
) >/dev/null 2>&1 &
printf '%s\n' "$!" > "$3"
sleep 10
"#,
                Duration::from_millis(500),
                "AVALONOS_AUTOUPDATE_FAIL step=update reason=timeout rc=timeout\n",
            ),
            (
                r#"PATH=/usr/bin:/bin
(
    : > "$1"
    sleep 1
    printf 'corrupt\n' > "$2"
) >/dev/null 2>&1 &
printf '%s\n' "$!" > "$3"
i=0
while [ ! -f "$1" ] && [ "$i" -lt 200 ]; do
    sleep 0.01
    i=$((i + 1))
done
kill -9 "$$"
"#,
                Duration::from_secs(10),
                "AVALONOS_AUTOUPDATE_FAIL step=update reason=signal rc=signal-9\n",
            ),
        ];

        for (script, timeout, expected_update_fail) in cases {
            let t = setup();
            let scratch = tempfile::tempdir().unwrap();
            let ready = scratch.path().join("ready");
            let boot_file = scratch.path().join("boot.img");
            let pid_file = scratch.path().join("grandchild.pid");
            let runner = SubprocessRunner {
                calls: RefCell::new(vec![]),
                script: script.into(),
                timeout,
                ready,
                boot_file: boot_file.clone(),
                pid_file,
            };
            let (ok, _out, err) = run_captured(&t, &runner, false);
            assert!(!ok);
            assert!(err.contains(expected_update_fail), "missing {expected_update_fail:?} in {err}");
            assert_eq!(
                *runner.calls.borrow(),
                vec![
                    format!("{}:", core::SCAN),
                    format!("{}:--assumeno --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --dump-repo-config=*", core::DNF5),
                    format!("{}:--assumeno --refresh --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 makecache", core::DNF5),
                format!("{}:--setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --setopt=metadata_expire=never --setopt=cacheonly=metadata automatic --downloadupdates --installupdates", core::DNF5),
                    format!("{}:verify", core::BOOT_BASELINE),
                ]
            );
            assert_eq!(read_status(&t)["result"], "failed");
            assert_eq!(read_status(&t)["failed_step"], "update");
            std::thread::sleep(Duration::from_millis(1200));
            assert!(!boot_file.exists(), "surviving delayed writer modified boot file after verify");
        }
    }

    #[test] fn subprocess_detached_setsid_writer_killed_and_fails_closed_before_verify() {
        struct DetachedRunner {
            calls: RefCell<Vec<String>>,
            script: String,
            timeout: Duration,
            ready: std::path::PathBuf,
            boot_file: std::path::PathBuf,
            pid_file: std::path::PathBuf,
        }
        impl Runner for DetachedRunner {
            fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                self.calls.borrow_mut().push(format!("{program}:{}", args.join(" ")));
                if args.iter().any(|a| a == "makecache") {
                return Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] });
            }
            if args.iter().any(|a| a == crate::repo_keys::DUMP_ARG) {
                    return Ok(Output { status: ExitStatus::from_raw(0), stdout: crate::repo_keys::BENIGN_DUMP.as_bytes().to_vec(), stderr: vec![] });
                }
                if program == core::SCAN {
                    Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
                } else if program == core::DNF5 && args.iter().any(|a| a == "automatic") {
                    let sh_args = vec![
                        "-c".into(),
                        self.script.clone(),
                        "_".into(),
                        self.ready.to_string_lossy().into_owned(),
                        self.boot_file.to_string_lossy().into_owned(),
                        self.pid_file.to_string_lossy().into_owned(),
                    ];
                    core::run_command_for_test(
                        std::ffi::OsStr::new("/bin/sh"),
                        &sh_args,
                        None,
                        self.timeout,
                        Duration::from_secs(5),
                    )
                } else {
                    panic!("must fail closed before {program}:{args:?}");
                }
            }
        }

        let cases = [
            // Transaction exits 0 while a double-forked setsid() child with closed stdio sleeps to write a marker.
            (
                r#"PATH=/usr/bin:/bin
(
    setsid /bin/sh -c '
        printf "%s\n" "$$" > "$3"
        : > "$1"
        sleep 1
        printf "corrupt\n" > "$2"
    ' _ "$1" "$2" "$3" </dev/null >/dev/null 2>&1 &
)
i=0
while [ ! -f "$1" ] && [ "$i" -lt 200 ]; do
    sleep 0.01
    i=$((i + 1))
done
exit 0
"#,
                Duration::from_secs(10),
            ),
            // Transaction is SIGKILLed while a double-forked setsid() child with closed stdio sleeps to write a marker.
            (
                r#"PATH=/usr/bin:/bin
(
    setsid /bin/sh -c '
        printf "%s\n" "$$" > "$3"
        : > "$1"
        sleep 1
        printf "corrupt\n" > "$2"
    ' _ "$1" "$2" "$3" </dev/null >/dev/null 2>&1 &
)
i=0
while [ ! -f "$1" ] && [ "$i" -lt 200 ]; do
    sleep 0.01
    i=$((i + 1))
done
kill -9 "$$"
"#,
                Duration::from_secs(10),
            ),
        ];

        for (script, timeout) in cases {
            let t = setup();
            let scratch = tempfile::tempdir().unwrap();
            let ready = scratch.path().join("ready");
            let boot_file = scratch.path().join("boot.img");
            let pid_file = scratch.path().join("detached.pid");
            let runner = DetachedRunner {
                calls: RefCell::new(vec![]),
                script: script.into(),
                timeout,
                ready: ready.clone(),
                boot_file: boot_file.clone(),
                pid_file: pid_file.clone(),
            };
            let (ok, out, err) = run_captured(&t, &runner, false);
            assert!(!ok);
            assert_eq!(
                *runner.calls.borrow(),
                vec![
                    format!("{}:", core::SCAN),
                    format!("{}:--assumeno --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --dump-repo-config=*", core::DNF5),
                    format!("{}:--assumeno --refresh --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 makecache", core::DNF5),
                format!("{}:--setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 --setopt=metadata_expire=never --setopt=cacheonly=metadata automatic --downloadupdates --installupdates", core::DNF5),
                ],
                "boot-baseline verify must not run after detached descendant detection"
            );
            assert!(err.contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=quiescence-failed rc=quiescence\n"));
            assert!(err.contains("AVALONOS_AUTOUPDATE_FAIL step=verify reason=quiescence-failed rc=quiescence recovery_required=1\n"));
            assert!(out.ends_with("AVALONOS_AUTOUPDATE result=failed reason=update mode=security reboot_pending=false recovery_required=1\n"));
            let s = read_status(&t);
            assert_eq!(s["result"], "failed");
            assert_eq!(s["failed_step"], "update");
            assert_eq!(s["recovery_required"], true);
            let h = read_history_last(&t);
            assert_eq!(h["result"], "failed");
            assert_eq!(h["failed_step"], "update");
            assert_eq!(h["recovery_required"], true);
            assert!(ready.exists(), "detached setsid writer never started");
            let gpid: i32 = fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
            assert_eq!(
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(gpid), None::<nix::sys::signal::Signal>),
                Err(nix::errno::Errno::ESRCH),
                "detached setsid writer survived quiescence"
            );
            assert!(!boot_file.exists());
            std::thread::sleep(Duration::from_millis(1200));
            assert!(!boot_file.exists(), "detached setsid writer modified boot file after fail-closed return");
        }
    }

    #[test]
    fn metadata_key_refusal_stops_automatic() {
        struct Refusal { calls: RefCell<Vec<Vec<String>>> }
        impl Runner for Refusal {
            fn run(&self, _: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                self.calls.borrow_mut().push(args.to_vec());
                let stdout = if args.iter().any(|a| a == crate::repo_keys::DUMP_ARG) { crate::repo_keys::BENIGN_DUMP.as_bytes().to_vec() } else { vec![] };
                let stderr = if args.iter().any(|a| a == "makecache") { b"Importing OpenPGP key\n".to_vec() } else { vec![] };
                Ok(Output { status: ExitStatus::from_raw(0), stdout, stderr })
            }
        }
        let t = setup();
        let runner = Refusal { calls: RefCell::new(vec![]) };
        let (ok, _, err) = run_captured(&t, &runner, false);
        assert!(!ok);
        assert!(err.contains("metadata-refresh-refused"));
        let calls = runner.calls.borrow();
        assert!(calls.iter().any(|a| a == &crate::METADATA_REFRESH.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()));
        assert!(!calls.iter().any(|a| a.iter().any(|v| v == "automatic")));
    }

    #[test]
    fn untrusted_repository_key_refuses_before_automatic() {
        struct Gate { calls: RefCell<Vec<String>>, dump: &'static str }
        impl Runner for Gate {
            fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
                self.calls.borrow_mut().push(format!("{program}:{}", args.join(" ")));
                if program == core::SCAN {
                    Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
                } else if args.iter().any(|a| a == crate::repo_keys::DUMP_ARG) {
                    Ok(Output { status: ExitStatus::from_raw(0), stdout: self.dump.as_bytes().to_vec(), stderr: vec![] })
                } else if program == core::BOOT_BASELINE {
                    Ok(Output { status: ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
                } else {
                    panic!("transaction must not start: {program}:{}", args.join(" "));
                }
            }
        }
        let hostile = "======== \"fedora\" repository configuration: ========\nenabled = 1\ngpgkey = https://example.invalid/key\n";
        let t = setup();
        let runner = Gate { calls: RefCell::new(vec![]), dump: hostile };
        let (ok, out, err) = run_captured(&t, &runner, false);
        assert!(!ok);
        let phrase = format!("{}: fedora key-file-untrusted", crate::repo_keys::CHECK_FAILED);
        assert!(err.contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=key-check-failed rc=none\n"));
        assert!(err.contains(&phrase));
        assert!(out.contains(&phrase));
        assert!(runner.calls.borrow().iter().any(|call| call.contains(crate::repo_keys::DUMP_ARG)));
        assert!(runner.calls.borrow().iter().all(|call| !call.contains("automatic")));
        assert_eq!(read_status(&t)["failed_step"], "update");

        let broken = "this is not a repository dump\n";
        let t2 = setup();
        let runner = Gate { calls: RefCell::new(vec![]), dump: broken };
        let (ok, _out, err) = run_captured(&t2, &runner, false);
        assert!(!ok);
        assert!(err.contains("AVALONOS_AUTOUPDATE_FAIL step=update reason=key-check-failed rc=none\n"));
        assert!(err.contains(&format!("{}: - dump-unparsable", crate::repo_keys::CHECK_FAILED)));
        assert!(runner.calls.borrow().iter().all(|call| !call.contains("automatic")));
    }
}
