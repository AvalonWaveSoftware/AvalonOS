use crate::Secret;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const PKEXEC: &str = "/usr/bin/pkexec";
pub const RC_TIMEOUT: i32 = -2;
pub const SAVE_TIMEOUT_SECS: u64 = 90;
pub const TEST_TIMEOUT_SECS: u64 = 180;
pub const CLEAR_TIMEOUT_SECS: u64 = 90;
pub const HELPER: &str = "/usr/libexec/avalonos/email-alerts-helper";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field { Address, Relay, Port, User, Password, Input, TlsMode, TlsPin, TlsCa }
impl Field {
    pub fn name(self) -> &'static str { match self { Self::Address => "alert address", Self::Relay => "relay", Self::Port => "port", Self::User => "user", Self::Password => "password", Self::Input => "input", Self::TlsMode => "certificate check", Self::TlsPin => "certificate fingerprint", Self::TlsCa => "CA file" } }
    fn parse(s: &str) -> Option<Self> { match s { "address" => Some(Self::Address), "relay" => Some(Self::Relay), "port" => Some(Self::Port), "user" => Some(Self::User), "password" => Some(Self::Password), "input" => Some(Self::Input), "tls_mode" => Some(Self::TlsMode), "tls_pin" => Some(Self::TlsPin), "tls_ca" => Some(Self::TlsCa), _ => None } }
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings { pub address: String, pub relay: String, pub port: String, pub user: String, pub tls_mode: TlsMode, pub tls_pin: String }
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TlsMode { #[default] Public, Pin, Ca }
impl TlsMode { pub fn name(self) -> &'static str { match self { Self::Public => "public", Self::Pin => "pin", Self::Ca => "ca" } } }
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CaChoice { #[default] None, Keep, New(String) }
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status { pub settings: Settings, pub password_set: bool, pub ca_set: bool }
pub enum PasswordChoice { None, Keep, New(Secret) }
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome { Ok, Invalid(Field), NotAuthorized, Failed, TlsFailed, CertFailed, AuthFailed, PolicyBlocked, Unknown }
#[derive(Debug, Clone, Copy)]
pub enum Action { Save, Test, Clear }
pub fn message(action: Action, outcome: &Outcome) -> String {
    let text = match outcome {
        Outcome::NotAuthorized => "Not authorized",
        Outcome::Invalid(field) => return format!("Check the {}", field.name()),
        Outcome::Unknown => match action { Action::Save => "Result unknown: no answer in time. Reopen this page to see what was saved.", Action::Test => "Result unknown: no answer in time. Send the test again.", Action::Clear => "Result unknown: no answer in time. Reopen this page to see the current settings." },
        Outcome::Ok => match action { Action::Save => "Saved", Action::Test => "Test email sent", Action::Clear => "Cleared: alerts go to local root mail" },
        Outcome::PolicyBlocked if matches!(action, Action::Save) => "Not saved: this machine has a Postfix TLS override (smtp_tls_policy_maps, smtp_tls_per_site or a master.cf -o setting) that could allow unencrypted mail. Remove it first.",
        Outcome::PolicyBlocked if matches!(action, Action::Test) => "Test not run: this machine has a Postfix TLS override (smtp_tls_policy_maps, smtp_tls_per_site or a master.cf -o setting) that could allow unencrypted mail. Remove it first.",
        Outcome::TlsFailed if matches!(action, Action::Test) => "Test failed: the relay did not provide TLS encryption. Relays without TLS are not supported.",
        Outcome::CertFailed if matches!(action, Action::Test) => "Test failed: the relay's certificate could not be verified. For a self-signed relay choose Pin fingerprint or Custom CA file. The connection is never made without verification.",
        Outcome::AuthFailed if matches!(action, Action::Test) => "Test failed: the relay refused the login",
        _ => match action { Action::Save => "Could not save", Action::Test => "Test email failed", Action::Clear => "Could not clear" },
    };
    text.to_owned()
}

pub fn save_message(outcome: &Outcome, relay_empty: bool) -> String {
    if relay_empty && *outcome == Outcome::Invalid(Field::Relay) {
        "A relay host is required to send alerts to another address. Leave it empty only for an address on this machine.".to_owned()
    } else {
        message(Action::Save, outcome)
    }
}

fn hostname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(|label| !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-') && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}
pub fn validate_address(s: &str) -> Result<(), Field> {
    let valid = s.is_ascii() && s.len() <= 254 && s.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty() && local.len() <= 64 && local.bytes().all(|b| b.is_ascii_alphanumeric() || b"._%+-".contains(&b)) && hostname(domain) && domain.rsplit_once('.').is_some_and(|(_, tld)| (2..=63).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic()))
    });
    if valid { Ok(()) } else { Err(Field::Address) }
}
pub fn validate_relay(s: &str) -> Result<(), Field> {
    let numeric = s.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if s.is_empty() || (hostname(s) && (!numeric || s.parse::<std::net::Ipv4Addr>().is_ok())) { Ok(()) } else { Err(Field::Relay) }
}
pub fn validate_port(s: &str) -> Result<(), Field> {
    if (1..=5).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u16>().is_ok_and(|n| n > 0) { Ok(()) } else { Err(Field::Port) }
}
pub fn validate_user(s: &str) -> Result<(), Field> {
    if s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._%+@-".contains(&b)) { Ok(()) } else { Err(Field::User) }
}
pub fn validate_password(s: &str) -> Result<(), Field> {
    if !s.is_empty() && s.len() <= 256 && !s.contains(['\n','\r','\0']) && s.trim() == s { Ok(()) } else { Err(Field::Password) }
}
pub fn validate_pin(s: &str) -> Result<(), Field> {
    let valid = if s.len() == 64 { s.bytes().all(|b| b.is_ascii_hexdigit()) } else { s.len() == 95 && s.split(':').count() == 32 && s.split(':').all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit())) };
    if valid { Ok(()) } else { Err(Field::TlsPin) }
}
pub fn normalize_pin(s: &str) -> String {
    let hex: Vec<u8> = s.bytes().filter(|b| *b != b':').map(|b| b.to_ascii_uppercase()).collect();
    hex.chunks(2).map(|pair| String::from_utf8_lossy(pair).into_owned()).collect::<Vec<_>>().join(":")
}
pub fn b64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(TABLE[((n >> 18) & 63) as usize] as char); out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' }); out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}
pub fn read_ca_file(path: impl AsRef<std::path::Path>) -> Result<String, Field> {
    let mut file = std::fs::File::open(path).map_err(|_| Field::TlsCa)?;
    let meta = file.metadata().map_err(|_| Field::TlsCa)?;
    if !meta.is_file() || meta.len() > 6000 { return Err(Field::TlsCa); }
    let mut bytes = Vec::new(); Read::by_ref(&mut file).take(6001).read_to_end(&mut bytes).map_err(|_| Field::TlsCa)?;
    if bytes.len() > 6000 { return Err(Field::TlsCa); }
    let text = std::str::from_utf8(&bytes).map_err(|_| Field::TlsCa)?;
    if text.contains('\r') { return Err(Field::TlsCa); }
    let mut lines = text.lines();
    if lines.next() != Some("-----BEGIN CERTIFICATE-----") { return Err(Field::TlsCa); }
    let mut body = false; let mut ended = false;
    for line in lines {
        if line == "-----END CERTIFICATE-----" && body && !ended { ended = true; }
        else if !ended && !line.is_empty() && line.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) { body = true; }
        else { return Err(Field::TlsCa); }
    }
    if !ended { return Err(Field::TlsCa); }
    Ok(b64_encode(&bytes))
}
pub fn parse_status(text: &str) -> Status {
    let mut status = Status::default();
    for line in text.lines() { if let Some((key, value)) = line.split_once('=') { match key {
        "address" => status.settings.address = value.into(), "relay" => status.settings.relay = value.into(), "port" => status.settings.port = value.into(), "user" => status.settings.user = value.into(), "password" => status.password_set = value == "set", "tls_mode" => status.settings.tls_mode = match value { "pin" => TlsMode::Pin, "ca" => TlsMode::Ca, _ => TlsMode::Public }, "tls_pin" => status.settings.tls_pin = value.into(), "tls_ca" => status.ca_set = value == "set", _ => ()
    } } }
    status
}
pub fn build_set_payload(settings: &Settings, choice: PasswordChoice, ca: CaChoice) -> Secret {
    let mut bytes = format!("address={}\nrelay={}\nport={}\nuser={}\n", settings.address, settings.relay, settings.port, settings.user).into_bytes();
    match choice { PasswordChoice::None => (), PasswordChoice::Keep => bytes.extend_from_slice(b"keep_password=yes\n"), PasswordChoice::New(secret) => { bytes.extend_from_slice(b"password="); bytes.extend_from_slice(secret.as_bytes()); bytes.push(b'\n'); } }
    if !settings.relay.is_empty() {
        bytes.extend_from_slice(format!("tls_mode={}\n", settings.tls_mode.name()).as_bytes());
        match settings.tls_mode {
            TlsMode::Pin => bytes.extend_from_slice(format!("tls_pin={}\n", normalize_pin(&settings.tls_pin)).as_bytes()),
            TlsMode::Ca => match ca { CaChoice::New(value) => bytes.extend_from_slice(format!("tls_ca={}\n", value).as_bytes()), CaChoice::Keep => bytes.extend_from_slice(b"keep_ca=yes\n"), CaChoice::None => () },
            TlsMode::Public => ()
        }
    }
    Secret::from_bytes(bytes)
}
pub fn outcome(rc: i32, stdout: &str) -> Outcome {
    if rc == RC_TIMEOUT { Outcome::Unknown }
    else if rc == 126 || rc == 127 { Outcome::NotAuthorized }
    else if rc == 0 && stdout.trim() == "ok" { Outcome::Ok }
    else if rc == 1 && stdout.trim() == "failed: policy" { Outcome::PolicyBlocked }
    else if rc == 1 && stdout.trim() == "failed: cert" { Outcome::CertFailed }
    else if rc == 1 && stdout.trim() == "failed: tls" { Outcome::TlsFailed }
    else if rc == 1 && stdout.trim() == "failed: auth" { Outcome::AuthFailed }
    else if rc == 2 { stdout.trim().strip_prefix("invalid: ").and_then(Field::parse).map_or(Outcome::Failed, Outcome::Invalid) }
    else { Outcome::Failed }
}
pub fn run_helper(program: &str, args: &[&str], stdin: Option<&[u8]>, timeout_secs: u64) -> (i32, String) {
    let Ok(mut child) = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() else { return (-1, String::new()); };
    let mut input = child.stdin.take().unwrap();
    let data = stdin.unwrap_or_default().to_vec();
    std::thread::spawn(move || { let mut data = Secret::from_bytes(data); let _ = input.write_all(data.as_bytes()); drop(input); std::hint::black_box(&mut data); });
    let mut out = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || { let mut result = Vec::new(); let mut buffer = [0; 4096]; while let Ok(n) = out.read(&mut buffer) { if n == 0 { break; } let keep = n.min(4096_usize.saturating_sub(result.len())); result.extend_from_slice(&buffer[..keep]); } let _ = sender.send(result); });
    let start = Instant::now();
    let rc = loop { match child.try_wait() { Ok(Some(s)) => break s.code().unwrap_or(-1), Ok(None) if start.elapsed() < Duration::from_secs(timeout_secs) => std::thread::sleep(Duration::from_millis(10)), Ok(None) => { let _ = child.kill(); let _ = child.wait(); break RC_TIMEOUT; }, Err(_) => { let _ = child.kill(); let _ = child.wait(); break -1; } } };
    // Detached threads cannot delay a timeout if a descendant inherited a pipe.
    if rc == -1 || rc == RC_TIMEOUT { return (rc, String::new()); }
    let remaining = Duration::from_secs(timeout_secs).saturating_sub(start.elapsed());
    let Ok(output) = receiver.recv_timeout(remaining) else { return (RC_TIMEOUT, String::new()); };
    (rc, String::from_utf8_lossy(&output).into_owned())
}
pub fn save(program: &str, settings: &Settings, choice: PasswordChoice, ca: CaChoice) -> Outcome {
    if !settings.relay.is_empty() {
        if settings.tls_mode == TlsMode::Pin && validate_pin(&settings.tls_pin).is_err() { return Outcome::Invalid(Field::TlsPin); }
        if settings.tls_mode == TlsMode::Ca && matches!(ca, CaChoice::None) { return Outcome::Invalid(Field::TlsCa); }
    }
    let payload = build_set_payload(settings, choice, ca);
    let args: Vec<&str> = if program == PKEXEC { vec![HELPER, "set"] } else { vec!["set"] };
    let (rc, output) = run_helper(program, &args, Some(payload.as_bytes()), SAVE_TIMEOUT_SECS);
    outcome(rc, &output)
}

fn simple_action(program: &str, action: &str, timeout: u64) -> Outcome {
    let args = if program == PKEXEC { vec![HELPER, action] } else { vec![action] };
    let (rc, output) = run_helper(program, &args, None, timeout);
    outcome(rc, &output)
}
pub fn test(program: &str) -> Outcome { simple_action(program, "test", TEST_TIMEOUT_SECS) }
pub fn clear(program: &str) -> Outcome { simple_action(program, "clear", CLEAR_TIMEOUT_SECS) }
