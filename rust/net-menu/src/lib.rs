//! Non-UI network-menu helpers. See notes/CODEX.md for port coverage.
pub mod email_alerts;
use std::collections::BTreeMap;

/// An owned secret that is overwritten before its allocation is released.
pub struct Secret(Vec<u8>);
impl Secret {
    pub fn new(value: impl Into<String>) -> Self { Self(value.into().into_bytes()) }
    pub fn from_bytes(value: Vec<u8>) -> Self { Self(value) }
    pub fn as_bytes(&self) -> &[u8] { &self.0 }
}
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        // Make the cleared buffer observable to the optimizer without unsafe code.
        std::hint::black_box(&mut self.0);
    }
}

/// Split nmcli terse fields, honoring backslash escapes.
pub fn nmcli_fields(line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut buf = String::new();
    let mut escaped = false;
    for ch in line.chars() {
        if escaped { buf.push(ch); escaped = false; }
        else if ch == '\\' { escaped = true; }
        else if ch == ':' { parts.push(std::mem::take(&mut buf)); }
        else { buf.push(ch); }
    }
    parts.push(buf);
    parts
}
/// Check the canonical UUID text shape.
pub fn _valid_uuid(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(i, b)| {
        if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() }
    })
}
// Python's str.isalnum uses alphabetic general categories plus numeric
// characters, not Rust's broader Unicode Alphabetic derived property (which
// includes combining marks such as U+0345).
fn python_is_alnum(ch: char) -> bool {
    static ALNUM: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let regex = ALNUM.get_or_init(|| regex::Regex::new(r"^[\p{L}\p{N}]$").expect("constant regex"));
    let mut bytes = [0; 4];
    regex.is_match(ch.encode_utf8(&mut bytes))
}
/// Encode an SSID as an iwd configuration filename stem.
pub fn iwd_ssid_config_stem(ssid: &str) -> String {
    if !ssid.is_empty() && ssid.chars().all(|c| python_is_alnum(c) || " _-".contains(c)) {
        return ssid.to_owned();
    }
    let mut result = String::from("=");
    for b in ssid.bytes() { use std::fmt::Write; let _ = write!(result, "{b:02x}"); }
    result
}
/// Split an iwd name into SSID and security type.
pub fn split_iwd_qualified_name(name: &str) -> Option<(String, String)> {
    for kind in ["psk", "open", "8021x"] {
        if let Some(ssid) = name.strip_suffix(&format!(".{kind}")) {
            if !ssid.is_empty() { return Some((ssid.to_owned(), kind.to_owned())); }
        }
    }
    None
}
/// Remove iwd ANSI control sequences.
pub fn _iwd_list_plain(text: &str) -> String {
    regex::Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").expect("constant regex").replace_all(text, "").into_owned()
}
/// Check for both required iwd table headings.
pub fn _iwd_list_has_header(plain: &str) -> bool {
    let (mut title, mut columns) = (false, false);
    for line in plain.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let lower = line.to_lowercase();
        if lower.starts_with("known networks") && !columns { title = true; }
        if lower.starts_with("name") && lower.contains("security") { columns = true; }
    }
    title && columns
}
/// Parse iwd table rows, preserving incomplete-list information.
pub fn _iwd_list_data_rows(plain: &str) -> Option<Vec<(String, String)>> {
    if !_iwd_list_has_header(plain) { return None; }
    let (mut title, mut columns, mut past, mut invalid) = (false, false, false, false);
    let mut rows = Vec::new();
    for raw in plain.lines() {
        let stripped = raw.trim();
        if stripped.is_empty() { continue; }
        let lower = stripped.to_lowercase();
        if !past {
            if !title && lower.starts_with("known networks") { title = true; continue; }
            if lower.starts_with("name") && lower.contains("security") { columns = true; continue; }
            if stripped.chars().all(|c| c == '-' || c == '=') && columns { past = true; }
            continue;
        }
        if lower.contains("invalid utf-8 string") { invalid = true; continue; }
        let line = raw.strip_prefix("  ").unwrap_or(raw);
        let chars: Vec<char> = line.chars().collect();
        if chars.len() < 32 {
            let mut fields = line.split_whitespace();
            if let (Some(a), Some(b)) = (fields.next(), fields.next()) { rows.push((a.into(), b.into())); }
        } else {
            let name: String = chars[..32].iter().collect();
            let rest: String = chars[32..].iter().collect();
            rows.push((name.trim_end_matches(' ').into(), rest.trim_start_matches(' ').split_whitespace().next().unwrap_or("").into()));
        }
    }
    if invalid { rows.push((String::new(), "__invalid_utf8__".into())); }
    Some(rows)
}
/// Classify a qualified iwd network as present, absent, or unparseable.
pub fn iwctl_list_status(text: &str, name: &str) -> &'static str {
    let Some((ssid, typ)) = split_iwd_qualified_name(name) else { return "unparseable"; };
    let Some(rows) = _iwd_list_data_rows(&_iwd_list_plain(text)) else { return "unparseable"; };
    if rows.iter().any(|(n, s)| *n == ssid && *s == typ) { return "present"; }
    if rows.iter().any(|(_, s)| s == "__invalid_utf8__") { "unparseable" } else { "absent" }
}
/// Return whether a qualified network is explicitly present in an iwd table.
pub fn known_network_in_iwctl_list(text: &str, name: &str) -> bool { iwctl_list_status(text, name) == "present" }
/// Validate an ASCII Wi-Fi PSK or a 64-digit hexadecimal key.
pub fn psk_acceptable(password: &str) -> bool {
    let b = password.as_bytes();
    (b.len() == 64 && b.iter().all(u8::is_ascii_hexdigit)) ||
        ((8..=63).contains(&b.len()) && b.iter().all(|c| (0x20..=0x7e).contains(c)))
}
/// Extract an nmcli-added UUID-like token.
pub fn _added_uuid(text: &str) -> Option<String> {
    text.split(['(', ')']).map(str::trim).find(|s| s.chars().count() == 36 && s.chars().filter(|c| *c == '-').count() == 4).map(str::to_owned)
}
/// Return whether nmcli reports an open network.
pub fn is_open(security: &str) -> bool { matches!(security.trim(), "" | "--" | "none" | "None") }
/// Identify NetworkManager errors that request credentials.
pub fn needs_secrets(err: &str) -> bool {
    let low = err.to_lowercase();
    ["secrets", "password", "802-11-wireless-security", "no secrets", "authentication"].iter().any(|s| low.contains(s))
}
/// Reject characters unsafe in a VPN data field.
pub fn _vpn_data_ok(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c >= ' ' && c != '\u{7f}' && !",=\\'\"".contains(c))
}
/// Validate a libreswan gateway field.
pub fn _vpn_gateway_ok(value: &str) -> bool { _vpn_data_ok(value) && value.chars().all(|c| python_is_alnum(c) || "._-:[]".contains(c)) }
/// Return the warning for a short nonempty VPN PSK.
pub fn vpn_psk_strength_warning(psk: &str) -> &'static str {
    if !psk.is_empty() && psk.chars().count() < 20 { "pre-shared key is under 20 characters" } else { "" }
}
/// Reject empty VPN secrets and line delimiters.
pub fn _vpn_secret_ok(value: &str) -> bool { !value.is_empty() && !value.contains(['\n', '\r', '\0']) }
/// Parse NetworkManager VPN key-value data.
pub fn parse_vpn_data(raw: &str) -> BTreeMap<String, String> {
    parse_vpn_data_ordered(raw).into_iter().collect()
}

// Python dictionaries retain the first insertion position even if a key is
// assigned again. Preserve that order separately when classifying raw data.
fn parse_vpn_data_ordered(raw: &str) -> Vec<(String, String)> {
    let mut starts = vec![0];
    for (i, c) in raw.char_indices() {
        if c == ',' && raw[i + 1..].split(',').next().unwrap_or("").contains('=') {
            starts.push(i + 1);
        }
    }
    let mut positions = BTreeMap::<String, usize>::new();
    let mut out: Vec<(String, String)> = Vec::new();
    for (n, start) in starts.iter().enumerate() {
        let end = starts.get(n + 1).map_or(raw.len(), |v| v - 1);
        if let Some((key, value)) = raw[*start..end].split_once('=') {
            let key = key.trim();
            if key.is_empty() { continue; }
            let value = value.trim().to_owned();
            if let Some(index) = positions.get(key) {
                out[*index].1 = value;
            } else {
                positions.insert(key.to_owned(), out.len());
                out.push((key.to_owned(), value));
            }
        }
    }
    out
}

fn vpn_auth_kind_from_raw(raw: &str) -> &'static str {
    let mut folded = BTreeMap::new();
    for (key, value) in parse_vpn_data_ordered(raw) {
        folded.insert(key.to_lowercase(), value);
    }
    vpn_auth_kind(&folded)
}

/// Classify a VPN data map without guessing when it is empty.
pub fn vpn_auth_kind(data: &BTreeMap<String, String>) -> &'static str {
    if data.is_empty() { return "unknown"; }
    let folded: BTreeMap<String, &String> = data.iter().map(|(k,v)| (k.to_lowercase(), v)).collect();
    if folded.get("leftcert").is_some_and(|v| !v.is_empty()) { return "certificate"; }
    if folded.keys().any(|k| k == "leftxauthuser" || k.starts_with("xauth") || k.ends_with("username")) { return "eap"; }
    "psk"
}

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const APP_ID: &str = "AvalonOS-net";
pub const LIBRESWAN_SERVICE: &str = "org.freedesktop.NetworkManager.libreswan";
pub const EAP_USERNAME_PASSWORD_UNSUPPORTED: &str = "EAP username/password (unsupported)";
const IWD_TYPES: [&str; 3] = ["psk", "open", "8021x"];
const IWD_ERROR: &str = "avalonos-net-menu: could not clear saved Wi-Fi credentials for this network";

#[derive(Clone, Default)]
pub struct CommandResult { pub rc: i32, pub stdout: String, pub stderr: String }
pub trait Runner {
    fn run(&mut self, argv: &[String], timeout: Duration) -> io::Result<CommandResult>;
}
pub struct SystemRunner;
impl Runner for SystemRunner {
    fn run(&mut self, argv: &[String], timeout: Duration) -> io::Result<CommandResult> {
        if argv.is_empty() { return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command")); }
        let mut child = Command::new(&argv[0]).args(&argv[1..]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let mut out = child.stdout.take().expect("stdout piped");
        let mut err = child.stderr.take().expect("stderr piped");
        let stdout = std::thread::spawn(move || { let mut b = Vec::new(); let _ = out.read_to_end(&mut b); b });
        let stderr = std::thread::spawn(move || { let mut b = Vec::new(); let _ = err.read_to_end(&mut b); b });
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Ok(s),
                Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(10)),
                Ok(None) => { let _ = child.kill(); let _ = child.wait(); break Err(io::Error::new(io::ErrorKind::TimedOut, "command timed out")); }
                Err(e) => { let _ = child.kill(); let _ = child.wait(); break Err(e); }
            }
        };
        let stdout = stdout.join().unwrap_or_default();
        let stderr = stderr.join().unwrap_or_default();
        let rc = status?.code().unwrap_or(1);
        // Python's iwctl calls explicitly request surrogateescape.  Rust strings
        // cannot represent surrogate code points; preserve ASCII diagnostics and
        // mark undecodable bytes as replacement characters on this path only.
        let decode = |bytes: Vec<u8>| -> io::Result<String> {
            if argv.first().is_some_and(|name| name == "iwctl") {
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            } else {
                String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
            }
        };
        Ok(CommandResult { rc, stdout: decode(stdout)?, stderr: decode(stderr)? })
    }
}
fn command<R: Runner + ?Sized>(runner: &mut R, args: &[&str], seconds: u64) -> io::Result<CommandResult> {
    runner.run(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(), Duration::from_secs(seconds))
}
/// Run an argv command, returning trimmed output or its exit status.
pub fn run<R: Runner + ?Sized>(runner: &mut R, args: &[&str], capture: bool, timeout: u64) -> Result<String, i32> {
    match command(runner, args, timeout) {
        Ok(r) if capture => Ok(r.stdout.trim().to_owned()),
        Ok(r) => Err(r.rc),
        Err(_) if capture => Ok(String::new()),
        Err(_) => Err(1),
    }
}
fn output<R: Runner + ?Sized>(runner: &mut R, args: &[&str], timeout: u64) -> String { run(runner, args, true, timeout).unwrap_or_default() }
/// Return XDG_RUNTIME_DIR or the original missing-runtime error.
pub fn runtime_dir() -> Result<PathBuf, &'static str> {
    std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()).map(PathBuf::from).ok_or("avalonos-net-menu: XDG_RUNTIME_DIR is not set")
}
/// Remove stale files owned by the network-menu passwd-file prefix.
pub fn _clear_stale_nm_tempfiles() -> Result<(), &'static str> {
    let dir = runtime_dir()?;
    if let Ok(entries) = fs::read_dir(dir) { for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with("avalonos-nm-") && entry.path().is_file() { let _ = fs::remove_file(entry.path()); }
    }}
    Ok(())
}
/// Terminate the prior menu instance if the pidfile names a live process.
pub fn already_running() -> Result<bool, &'static str> {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    let path = runtime_dir()?.join("avalonos-net.pid");
    if !path.exists() { return Ok(false); }
    let found = fs::read_to_string(&path).ok().and_then(|s| s.trim().parse::<i32>().ok()).is_some_and(|n| {
        let pid = Pid::from_raw(n);
        kill(pid, None).is_ok() && kill(pid, Signal::SIGTERM).is_ok()
    });
    let _ = fs::remove_file(path);
    Ok(found)
}
/// Start an argv command in a new session, without shell interpolation.
#[cfg(target_os = "linux")]
pub fn spawn(args: &[&str]) -> io::Result<()> {
    use nix::spawn::{posix_spawnp, PosixSpawnAttr, PosixSpawnFileActions, PosixSpawnFlags};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let invalid = |error| io::Error::new(io::ErrorKind::InvalidInput, error);
    let Some(program) = args.first() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command"));
    };
    let argv = args.iter().map(|value| CString::new(*value).map_err(invalid)).collect::<io::Result<Vec<_>>>()?;
    let environment = std::env::vars_os().map(|(key, value)| {
        let mut bytes = key.as_os_str().as_bytes().to_vec();
        bytes.push(b'=');
        bytes.extend_from_slice(value.as_os_str().as_bytes());
        CString::new(bytes).map_err(invalid)
    }).collect::<io::Result<Vec<_>>>()?;
    let nix_error = |error: nix::errno::Errno| io::Error::from_raw_os_error(error as i32);
    let mut attributes = PosixSpawnAttr::init().map_err(nix_error)?;
    // GNU libc's POSIX_SPAWN_SETSID (spawn.h) is 0x80. nix 0.31's
    // typed flags do not name it, but preserve it with from_bits_retain.
    const GNU_POSIX_SPAWN_SETSID: i32 = 0x80;
    attributes.set_flags(PosixSpawnFlags::from_bits_retain(GNU_POSIX_SPAWN_SETSID)).map_err(nix_error)?;
    let actions = PosixSpawnFileActions::init().map_err(nix_error)?;
    let program = CString::new(*program).map_err(invalid)?;
    posix_spawnp(&program, &actions, &attributes, &argv, &environment).map_err(nix_error)?;
    Ok(())
}

/// Start an argv command in a separate process group on other Unix hosts.
#[cfg(not(target_os = "linux"))]
pub fn spawn(args: &[&str]) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    if args.is_empty() { return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command")); }
    Command::new(args[0]).args(&args[1..]).process_group(0).spawn().map(|_| ())
}
/// Query the Wi-Fi radio state.
pub fn wifi_on<R: Runner + ?Sized>(r: &mut R) -> bool { output(r, &["nmcli", "-t", "radio", "wifi"], 30) == "enabled" }
/// Return the first Wi-Fi device name.
pub fn wifi_device<R: Runner + ?Sized>(r: &mut R) -> String {
    for line in output(r, &["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"], 30).lines() {
        let fields = nmcli_fields(line); if fields.len() >= 2 && fields[1] == "wifi" { return fields[0].clone(); }
    } String::new()
}
/// Return the first reported IPv4 address.
pub fn ipv4<R: Runner + ?Sized>(r: &mut R) -> String {
    for line in output(r, &["nmcli", "-t", "-f", "IP4.ADDRESS", "device", "show"], 30).lines() {
        if line.starts_with("IP4.ADDRESS") && line.contains('/') { return line.split_once(':').map_or(line, |(_,v)| v).split('/').next().unwrap_or("").into(); }
    } String::new()
}
/// List names of saved Wi-Fi profiles.
pub fn saved_wifi<R: Runner + ?Sized>(r: &mut R) -> BTreeSet<String> {
    output(r, &["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"], 30).lines().filter_map(|line| {
        let p = nmcli_fields(line); (p.len() >= 2 && p[1] == "802-11-wireless").then(|| p[0].clone())
    }).collect()
}
/// Read one profile SSID using unescaped nmcli output.
pub fn wifi_profile_ssid<R: Runner + ?Sized>(r: &mut R, uuid: &str) -> String {
    output(r, &["nmcli", "-e", "no", "-g", "802-11-wireless.ssid", "connection", "show", "uuid", uuid], 30)
}
/// Find Wi-Fi profile UUIDs matching an SSID.
pub fn wifi_uuids_for_ssid<R: Runner + ?Sized>(r: &mut R, ssid: &str) -> Vec<String> {
    let list = output(r, &["nmcli", "-t", "-f", "UUID,TYPE", "connection", "show"], 30);
    let mut found = Vec::new();
    for line in list.lines() { let p = nmcli_fields(line); if p.len() >= 2 && p[1] == "802-11-wireless" && wifi_profile_ssid(r, &p[0]) == ssid { found.push(p[0].clone()); } }
    found
}
/// Resolve the AvalonOS state directory.
pub fn _state_dir() -> Option<PathBuf> {
    if let Some(root) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) { return Some(PathBuf::from(root).join("avalonos")); }
    std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|v| PathBuf::from(v).join(".local/state/avalonos"))
}
/// Resolve the menu-owned profile registry path.
pub fn _registry_path() -> Option<PathBuf> { _state_dir().map(|p| p.join("net-menu.uuids")) }
/// Read valid UUIDs without following a registry symlink.
pub fn _read_registry_lines(path: &Path) -> BTreeSet<String> {
    let Ok(file) = OpenOptions::new().read(true).custom_flags(nix::libc::O_NOFOLLOW).open(path) else { return BTreeSet::new(); };
    let mut bytes = Vec::new();
    if file.take(1 << 20).read_to_end(&mut bytes).is_err() { return BTreeSet::new(); }
    String::from_utf8_lossy(&bytes).lines().map(str::trim).filter(|s| _valid_uuid(s)).map(str::to_owned).collect()
}
/// Atomically replace the UUID registry with mode 0600.
pub fn _write_registry(path: &Path, uuids: &BTreeSet<String>) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent"))?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) { return Ok(()); }
    let clean: Vec<_> = uuids.iter().filter(|u| _valid_uuid(u)).collect();
    if clean.is_empty() { let _ = fs::remove_file(path); return Ok(()); }
    let mut tmp = tempfile::Builder::new().prefix("net-menu.uuids.").tempfile_in(parent)?;
    for uuid in clean { writeln!(tmp, "{uuid}")?; }
    tmp.flush()?; tmp.as_file().sync_all()?; tmp.as_file().set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.persist(path).map_err(|e| e.error)?; Ok(())
}
/// Record a valid menu-created profile UUID.
pub fn remember_menu_profile(uuid: &str) {
    if !_valid_uuid(uuid) { return; }
    if let Some(path) = _registry_path() { let mut items = _read_registry_lines(&path); items.insert(uuid.into()); let _ = _write_registry(&path, &items); }
}
/// Read the menu-owned profile UUIDs.
pub fn menu_profile_uuids() -> BTreeSet<String> { _registry_path().map_or_else(BTreeSet::new, |p| _read_registry_lines(&p)) }
/// Remove a UUID from the menu-owned registry.
pub fn forget_menu_profile(uuid: &str) {
    if uuid.is_empty() { return; }
    if let Some(path) = _registry_path() { let mut items = menu_profile_uuids(); items.remove(uuid); let _ = _write_registry(&path, &items); }
}
/// Check that the iwd unit is active.
pub fn iwd_service_is_active<R: Runner + ?Sized>(r: &mut R) -> bool {
    command(r, &["systemctl", "is-active", "iwd"], 30).is_ok_and(|v| v.rc == 0 && v.stdout.trim() == "active")
}
/// Probe a qualified iwd network, preserving ambiguous failures.
pub fn known_network_show_present<R: Runner + ?Sized>(r: &mut R, name: &str) -> Option<bool> {
    if name.is_empty() { return None; }
    let args = ["iwctl", "--", "known-networks", name, "show"];
    let result = command(r, &args, 30).or_else(|_| command(r, &args, 30)).ok()?;
    if result.rc == 0 { return Some(true); }
    let text = format!("{}\n{}", result.stdout, result.stderr).to_lowercase();
    if ["no network", "not found", "does not exist", "no such"].iter().any(|s| text.contains(s)) { Some(false) } else { None }
}
/// Forget all iwd security types and fail closed if absence is uncertain.
pub fn forget_iwd_known_network<R: Runner + ?Sized>(r: &mut R, ssid: &str) -> bool {
    if ssid.is_empty() { return false; }
    if !iwd_service_is_active(r) { eprintln!("{IWD_ERROR}"); return false; }
    let mut ok = true;
    for typ in IWD_TYPES {
        let name = format!("{ssid}.{typ}");
        let args = ["iwctl", "--", "known-networks", name.as_str(), "forget"];
        let result = match command(r, &args, 30) { Ok(v) => v, Err(_) => { eprintln!("{IWD_ERROR}"); return false; } };
        let result = if result.rc == 0 { match command(r, &args, 30) { Ok(v) => v, Err(_) => { eprintln!("{IWD_ERROR}"); return false; } } } else { result };
        let error = if result.stderr.is_empty() { &result.stdout } else { &result.stderr }.to_lowercase();
        if result.rc != 0 && ["no network", "not found", "does not exist"].iter().any(|s| error.contains(s)) && iwd_service_is_active(r) {
            match known_network_show_present(r, &name) {
                Some(false) => continue,
                None => {
                    match command(r, &["iwctl", "--", "known-networks", "list"], 30) {
                        Ok(probe) if probe.rc == 0 && iwctl_list_status(&format!("{}\n{}", probe.stdout, probe.stderr), &name) == "absent" => continue,
                        Err(_) => { eprintln!("{IWD_ERROR}"); return false; },
                        _ => (),
                    }
                },
                Some(true) => (),
            }
        }
        eprintln!("{IWD_ERROR}"); ok = false;
    } ok
}
/// Delete a NetworkManager UUID and forget it on success.
pub fn delete_connection<R: Runner + ?Sized>(r: &mut R, uuid: &str) {
    if command(r, &["nmcli", "connection", "delete", "uuid", uuid], 30).is_ok_and(|v| v.rc == 0) { forget_menu_profile(uuid); }
    else { eprintln!("avalonos-net-menu: connection delete failed"); }
}
/// Delete older matching profiles only when recorded as menu-owned.
pub fn delete_older_menu_profiles<R: Runner + ?Sized>(r: &mut R, ssid: &str, active: &str) {
    let owned = menu_profile_uuids();
    for uuid in wifi_uuids_for_ssid(r, ssid) { if uuid != active && owned.contains(&uuid) { delete_connection(r, &uuid); } }
}
/// A Wi-Fi access point displayed by the menu.
#[derive(Clone, serde::Serialize)]
pub struct AccessPoint { pub ssid: String, pub security: String, pub signal: i64, pub in_use: bool, pub open: bool }
/// Access-point type used by the GTK front end.
pub type Ap = AccessPoint;

/// Scan for networks and collapse duplicate SSIDs.
pub fn list_aps<R: Runner + ?Sized>(r: &mut R) -> Vec<Ap> {
    let out = output(r, &["nmcli", "-t", "-f", "IN-USE,SSID,SECURITY,SIGNAL", "device", "wifi", "list", "--rescan", "yes"], 20);
    let mut by_ssid = BTreeMap::<String, AccessPoint>::new();
    for line in out.lines() {
        let p = nmcli_fields(line); if p.len() < 4 || p[1].is_empty() { continue; }
        let row = AccessPoint { ssid: p[1].clone(), security: p[2].clone(), signal: p[3].trim().parse().unwrap_or(0), in_use: p[0] == "*", open: is_open(&p[2]) };
        if by_ssid.get(&row.ssid).is_none_or(|prev| row.in_use || row.signal > prev.signal) { by_ssid.insert(row.ssid.clone(), row); }
    }
    let mut rows: Vec<_> = by_ssid.into_values().collect();
    rows.sort_by(|a,b| b.in_use.cmp(&a.in_use).then_with(|| b.signal.cmp(&a.signal)).then_with(|| a.ssid.to_lowercase().cmp(&b.ssid.to_lowercase()))); rows
}
fn result_message(result: CommandResult, fallback: &str) -> (bool, String) {
    if result.rc == 0 { return (true, String::new()); }
    let message = if !result.stderr.is_empty() { &result.stderr } else { &result.stdout }.trim();
    (false, if message.is_empty() { fallback.into() } else { message.into() })
}
fn uuid_v4() -> io::Result<String> {
    let mut bytes = [0u8; 16]; File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40; bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
}
// The temporary file owns its cleanup guard before either fallible operation.
fn passwd_file_in<W, C>(
    runtime: &Path,
    lines: &[(&str, &Secret)],
    write_contents: W,
    set_mode: C,
) -> io::Result<tempfile::TempPath>
where
    W: FnOnce(&mut tempfile::NamedTempFile, &[(&str, &Secret)]) -> io::Result<()>,
    C: FnOnce(&File) -> io::Result<()>,
{
    let mut file = tempfile::Builder::new()
        .prefix("avalonos-nm-")
        .tempfile_in(runtime)?;
    write_contents(&mut file, lines)?;
    file.flush()?;
    set_mode(file.as_file())?;
    Ok(file.into_temp_path())
}

fn passwd_file(lines: &[(&str, &Secret)]) -> io::Result<tempfile::TempPath> {
    let runtime = runtime_dir().map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?;
    passwd_file_in(
        &runtime,
        lines,
        |file, lines| {
            for (key, secret) in lines {
                file.write_all(key.as_bytes())?;
                file.write_all(secret.as_bytes())?;
                if !secret.as_bytes().ends_with(b"\n") {
                    file.write_all(b"\n")?;
                }
            }
            Ok(())
        },
        |file| file.set_permissions(fs::Permissions::from_mode(0o600)),
    )
}

#[cfg(test)]
mod passwd_file_tests {
    use super::*;

    #[test]
    fn injected_write_and_chmod_failures_remove_the_file() {
        for fail_write in [true, false] {
            let runtime = tempfile::tempdir().unwrap();
            let secret = Secret::new(format!("public-test-{}", "secret"));
            let result = passwd_file_in(
                runtime.path(),
                &[("test:", &secret)],
                |file, _| {
                    file.write_all(b"partial")?;
                    if fail_write { Err(io::Error::other("synthetic write failure")) } else { Ok(()) }
                },
                |_| Err(io::Error::other("synthetic chmod failure")),
            );
            let error = result.err().expect("injected failure");
            assert_eq!(error.kind(), io::ErrorKind::Other);
            assert!(std::fs::read_dir(runtime.path()).unwrap().next().is_none());
        }
    }
}

/// Connect an open or protected network with scoped passwd-file cleanup.
pub fn connect_wifi<R: Runner + ?Sized>(r: &mut R, ssid: &str, password: Option<&Secret>) -> io::Result<(bool, String)> {
    if let Some(secret) = password {
        let valid = std::str::from_utf8(secret.as_bytes()).is_ok_and(psk_acceptable);
        if !valid { return Ok((false, "invalid password".into())); }
        if runtime_dir().is_err() { return Ok((false, "XDG_RUNTIME_DIR is not set".into())); }
        let file = passwd_file(&[("802-11-wireless-security.psk:", secret)])?;
        let uuid = uuid_v4()?;
        let name = format!("avalonos-{}-{}", std::process::id(), &uuid[..8]);
        // Cleanup the created profile on every failed or exceptional activation.
        let added = command(r, &["nmcli", "connection", "add", "type", "wifi", "ifname", "*", "con-name", &name, "connection.uuid", &uuid, "ssid", ssid, "wifi-sec.key-mgmt", "wpa-psk"], 30);
        let add = match added { Ok(v) => v, Err(e) => { delete_connection(r, &uuid); return Err(e); } };
        if add.rc != 0 { delete_connection(r, &uuid); return Ok(result_message(add, "could not create connection")); }
        remember_menu_profile(&uuid);
        if !forget_iwd_known_network(r, ssid) { delete_connection(r, &uuid); return Ok((false, "could not clear saved Wi-Fi credentials for this network".into())); }
        let path = file.to_string_lossy();
        let activation = command(r, &["nmcli", "-w", "25", "connection", "up", "uuid", &uuid, "passwd-file", &path], 30);
        drop(file);
        match activation {
            Ok(v) if v.rc == 0 => { delete_older_menu_profiles(r, ssid, &uuid); Ok((true, String::new())) },
            Ok(v) => { delete_connection(r, &uuid); Ok(result_message(v, "could not connect")) },
            Err(e) => { delete_connection(r, &uuid); Err(e) },
        }
    } else {
        for uuid in wifi_uuids_for_ssid(r, ssid) {
            if command(r, &["nmcli", "-w", "25", "connection", "up", "uuid", &uuid], 30)?.rc == 0 { return Ok((true, String::new())); }
        }
        Ok(result_message(command(r, &["nmcli", "-w", "25", "device", "wifi", "connect", ssid], 30)?, "could not connect"))
    }
}
/// Read a VPN profile data field without nmcli escaping.
pub fn _nmcli_vpn_data_raw<R: Runner + ?Sized>(r: &mut R, uuid: &str) -> Option<String> {
    let result = command(r, &["nmcli", "-e", "no", "-g", "vpn.data", "connection", "show", "uuid", uuid], 30).ok()?;
    let raw = result.stdout.trim(); if result.rc != 0 || raw.is_empty() { None } else { Some(raw.into()) }
}
/// Read and classify a VPN profile.
pub fn vpn_auth_kind_for_uuid<R: Runner + ?Sized>(r: &mut R, uuid: &str) -> &'static str {
    _nmcli_vpn_data_raw(r, uuid).map_or("unknown", |raw| vpn_auth_kind_from_raw(&raw))
}
/// A NetworkManager libreswan profile.
#[derive(serde::Serialize)]
pub struct VpnProfile { pub uuid: String, pub name: String, pub data: BTreeMap<String,String>, pub kind: String }
/// List NetworkManager libreswan profiles.
pub fn list_libreswan_profiles<R: Runner + ?Sized>(r: &mut R) -> Vec<VpnProfile> {
    let list = output(r, &["nmcli", "-t", "-f", "UUID,TYPE,NAME", "connection", "show"], 30);
    let mut rows = Vec::new();
    for line in list.lines() {
        let p = nmcli_fields(line); if p.len() < 3 || p[1] != "vpn" { continue; }
        if output(r, &["nmcli", "-e", "no", "-g", "vpn.service-type", "connection", "show", "uuid", &p[0]], 30).trim() != LIBRESWAN_SERVICE { continue; }
        let raw = _nmcli_vpn_data_raw(r, &p[0]);
        let data = raw.as_deref().map(parse_vpn_data).unwrap_or_default();
        let kind = raw.as_deref().map_or("unknown", vpn_auth_kind_from_raw);
        rows.push(VpnProfile { uuid: p[0].clone(), name: p[2].clone(), data, kind: kind.into() });
    } rows
}
/// List active VPN profile UUIDs.
pub fn active_vpn_uuids<R: Runner + ?Sized>(r: &mut R) -> BTreeSet<String> {
    output(r, &["nmcli", "-t", "-f", "UUID,TYPE", "connection", "show", "--active"], 30).lines().filter_map(|line| {
        let p = nmcli_fields(line); (p.len() >= 2 && p[1] == "vpn").then(|| p[0].clone())
    }).collect()
}
/// Create a validated libreswan profile without placing secrets on argv.
pub fn add_libreswan_connection<R: Runner + ?Sized>(r: &mut R, name: &str, gateway: &str, kind: &str, _username: &str, cert: &str) -> io::Result<(Option<String>, String)> {
    if kind == "eap" { return Ok((None, EAP_USERNAME_PASSWORD_UNSUPPORTED.into())); }
    if !_vpn_data_ok(name) || !_vpn_gateway_ok(gateway) { return Ok((None, "invalid name or gateway".into())); }
    if kind != "psk" && kind != "certificate" { return Ok((None, "unsupported authentication type".into())); }
    let mut parts = vec![format!("right={gateway}"), "ikev2=insist".into(), "leftmodecfgclient=yes".into(), "narrowing=yes".into(), "leftsubnet=0.0.0.0/0".into()];
    if kind == "psk" { parts.extend(["authby=secret".into(), "pskvalue-flags=2".into()]); }
    else {
        if !_vpn_data_ok(cert) { return Ok((None, "invalid certificate nickname".into())); }
        parts.extend([format!("leftcert={cert}"), "leftid=%fromcert".into(), "rightca=%same".into()]);
    }
    let uuid = uuid_v4()?; let data = parts.join(",");
    let added = command(r, &["nmcli", "connection", "add", "type", "vpn", "vpn-type", "libreswan", "con-name", name, "connection.uuid", &uuid, "vpn.data", &data, "connection.autoconnect", "no"], 30)?;
    if added.rc != 0 { return Ok((None, result_message(added, "could not create connection").1)); }
    remember_menu_profile(&uuid); Ok((Some(uuid), String::new()))
}
/// Activate a profile with an ephemeral private passwd file.
pub fn _nmcli_up_passwd_file<R: Runner + ?Sized>(r: &mut R, uuid: &str, secret_lines: &[(&str, &Secret)]) -> io::Result<(bool, String)> {
    if runtime_dir().is_err() { return Ok((false, "XDG_RUNTIME_DIR is not set".into())); }
    let file = passwd_file(secret_lines)?;
    let path = file.to_string_lossy();
    let result = command(r, &["nmcli", "-w", "25", "connection", "up", "uuid", uuid, "passwd-file", &path], 30);
    drop(file); Ok(result_message(result?, "could not connect"))
}
/// Activate a supported VPN profile, optionally using a private PSK file.
pub fn connect_libreswan<R: Runner + ?Sized>(r: &mut R, uuid: &str, psk: Option<&Secret>, password: Option<&Secret>) -> io::Result<(bool, String)> {
    if password.is_some() { return Ok((false, EAP_USERNAME_PASSWORD_UNSUPPORTED.into())); }
    let kind = vpn_auth_kind_for_uuid(r, uuid);
    if kind == "eap" { return Ok((false, EAP_USERNAME_PASSWORD_UNSUPPORTED.into())); }
    if kind == "unknown" { return Ok((false, "unsupported or unreadable VPN authentication type".into())); }
    if let Some(psk) = psk {
        if kind != "psk" { return Ok((false, "unsupported or unreadable VPN authentication type".into())); }
        if !std::str::from_utf8(psk.as_bytes()).is_ok_and(_vpn_secret_ok) { return Ok((false, "invalid secret".into())); }
        return _nmcli_up_passwd_file(r, uuid, &[("vpn.secrets.pskvalue:", psk)]);
    }
    Ok(result_message(command(r, &["nmcli", "-w", "25", "connection", "up", "uuid", uuid], 30)?, "could not connect"))
}
/// Deactivate a VPN profile by UUID.
pub fn disconnect_libreswan<R: Runner + ?Sized>(r: &mut R, uuid: &str) -> io::Result<(bool, String)> {
    Ok(result_message(command(r, &["nmcli", "connection", "down", "uuid", uuid], 30)?, "could not disconnect"))
}
/// Create and activate a VPN profile, deleting it on activation failure.
pub fn configure_and_connect_libreswan<R: Runner + ?Sized>(r: &mut R, name: &str, gateway: &str, kind: &str, username: &str, cert: &str, psk: Option<&Secret>, password: Option<&Secret>) -> io::Result<(bool, String)> {
    let _ = password;
    if kind == "eap" { return Ok((false, EAP_USERNAME_PASSWORD_UNSUPPORTED.into())); }
    if kind == "psk" && !psk.is_some_and(|v| std::str::from_utf8(v.as_bytes()).is_ok_and(_vpn_secret_ok)) { return Ok((false, "invalid secret".into())); }
    let (uuid, error) = add_libreswan_connection(r, name, gateway, kind, username, cert)?;
    let Some(uuid) = uuid else { return Ok((false, error)); };
    let result = connect_libreswan(r, &uuid, if kind == "psk" { psk } else { None }, None);
    if !matches!(&result, Ok((true, _))) { delete_connection(r, &uuid); }
    result
}

/// A pidfile owned by this process; dropping it mirrors the UI's finally block.
pub struct PidFile(PathBuf);
impl PidFile {
    pub fn create() -> io::Result<Self> {
        let path = runtime_dir().map_err(io::Error::other)?.join("avalonos-net.pid");
        fs::write(&path, std::process::id().to_string())?;
        Ok(Self(path))
    }
}
impl Drop for PidFile { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }

/// Run work off the GTK thread and dispatch completion through its main context.
/// A panic still schedules completion, with both values absent because arbitrary
/// panic payloads cannot be converted to the caller's generic error type `E`.
pub fn in_thread<T, E, W, D>(work: W, done: D)
where
    T: Send + 'static,
    E: Send + 'static,
    W: FnOnce() -> Result<T, E> + Send + 'static,
    D: FnOnce(Option<T>, Option<E>) + Send + 'static,
{
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        gtk4::glib::idle_add_once(move || match result {
            Ok(Ok(value)) => done(Some(value), None),
            Ok(Err(error)) => done(None, Some(error)),
            Err(_) => done(None, None),
        });
    });
}
