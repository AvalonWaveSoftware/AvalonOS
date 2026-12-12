//! Bounded client for the privileged Software Center wrappers.
use std::{env, ffi::OsString, io::{self, BufRead, BufReader, Read, Write}, process::{Command, Stdio}, thread};
use crossterm::{execute, terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen}};
use serde_json::Value;

const LIMIT: usize = 1024 * 1024;
const LINES: usize = 10_000;
#[derive(Clone, Copy, Debug)]
pub enum Wrapper { Apps, Docs, UpdateAll, Source, CoreSource }
impl Wrapper {
    fn path(self) -> &'static str { match self {
        Self::Apps => "/usr/libexec/avalonos/sc-apps", Self::Docs => "/usr/libexec/avalonos/sc-docs",
        Self::UpdateAll => "/usr/libexec/avalonos/sc-update-all", Self::Source => "/usr/libexec/avalonos/sc-source",
        Self::CoreSource => "/usr/libexec/avalonos/sc-core-source",
    } }
    fn accepts(self, verb: &str) -> bool { match self {
        Self::Apps => ["install", "remove", "update", "undo"].contains(&verb),
        Self::Docs => ["docs-restore", "docs-undo", "docs-default", "docs-state", "repair-dnf-config"].contains(&verb),
        Self::UpdateAll => ["update-all", "update-all-plan"].contains(&verb),
        Self::Source => ["repo-list", "repo-add", "repo-edit", "repo-remove", "repo-enable", "repo-disable", "repo-undo", "remote-list", "remote-add", "remote-remove", "flathub-readd"].contains(&verb),
        Self::CoreSource => ["core-source-enable", "core-source-disable"].contains(&verb),
    } }
}
#[derive(Debug)]
pub struct HelperOutcome { pub progress: Vec<Value>, pub result: Value, pub success: bool }
#[derive(Debug)]
pub enum ClientError { InvalidInput, Io(io::Error), InvalidResponse, NoResponse, ResponseTooLarge, PlanDrift, AuthCancelled, AuthFailed, Terminal(io::Error) }
impl From<io::Error> for ClientError { fn from(e: io::Error) -> Self { Self::Io(e) } }
impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for ClientError {}

fn valid_env(name: &str, value: &OsString) -> bool {
    let Some(s) = value.to_str() else { return false };
    if s.is_empty() || s.len() > 4096 || s.chars().any(|c| c.is_control()) { return false; }
    match name {
        "DISPLAY" => s.bytes().all(|b| b.is_ascii_alphanumeric() || b".:_-[]".contains(&b)),
        "WAYLAND_DISPLAY" => !s.contains('/') && s != "." && s != ".." && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "XDG_RUNTIME_DIR" => s.starts_with('/') && !s.split('/').any(|p| p == ".." || p == "."),
        _ => false,
    }
}
fn parse_output<R: BufRead>(mut input: R) -> Result<(Vec<Value>, Value), ClientError> {
    let mut progress = Vec::new();
    let mut result = None;
    let mut total = 0usize;
    for _ in 0..LINES {
        let mut line = Vec::new();
        let count = input.by_ref().take((LIMIT + 1) as u64).read_until(b'\n', &mut line)?;
        if count == 0 { return result.map(|v| (progress, v)).ok_or(ClientError::NoResponse); }
        total = total.checked_add(count).ok_or(ClientError::ResponseTooLarge)?;
        if count > LIMIT || total > 16 * LIMIT { return Err(ClientError::ResponseTooLarge); }
        let value: Value = serde_json::from_slice(&line).map_err(|_| ClientError::InvalidResponse)?;
        match value.get("type").and_then(Value::as_str) {
            Some("progress") if result.is_none() && value.get("msg").and_then(Value::as_str).is_some() => progress.push(value),
            Some("result") if result.is_none() && value.get("ok").and_then(Value::as_bool).is_some() && value.get("code").and_then(Value::as_str).is_some() && value.get("detail").is_some() => result = Some(value),
            _ => return Err(ClientError::InvalidResponse),
        }
    }
    if input.fill_buf()?.is_empty() { result.map(|v| (progress, v)).ok_or(ClientError::InvalidResponse) } else { Err(ClientError::ResponseTooLarge) }
}
fn exit_error(code: Option<i32>) -> Option<ClientError> {
    match code { Some(75) => Some(ClientError::PlanDrift), Some(126) => Some(ClientError::AuthCancelled), Some(127) => Some(ClientError::AuthFailed), _ => None }
}
fn run(program: &str, wrapper: Wrapper, verb: &str, request: &Value) -> Result<HelperOutcome, ClientError> {
    if !wrapper.accepts(verb) { return Err(ClientError::InvalidInput); }
    let data = serde_json::to_vec(request).map_err(|_| ClientError::InvalidInput)?;
    if data.len() > LIMIT { return Err(ClientError::InvalidInput); }
    let mut command = Command::new(program);
    command.arg(wrapper.path()).arg(verb).env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    for name in ["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"] {
        if let Some(value) = env::var_os(name).filter(|v| valid_env(name, v)) { command.env(name, value); }
    }
    let mut child = command.spawn()?;
    let Some(mut stdin) = child.stdin.take() else { let _ = child.kill(); let _ = child.wait(); return Err(ClientError::InvalidResponse); };
    let Some(stdout) = child.stdout.take() else { let _ = child.kill(); let _ = child.wait(); return Err(ClientError::InvalidResponse); };
    let writer = thread::spawn(move || stdin.write_all(&data));
    let parsed = parse_output(BufReader::new(stdout));
    if parsed.is_err() && !matches!(parsed, Err(ClientError::NoResponse)) && matches!(child.try_wait(), Ok(None)) { let _ = child.kill(); }
    let status = child.wait();
    let written = writer.join().map_err(|_| ClientError::InvalidResponse)?;
    let status = status?;
    if let Some(error) = exit_error(status.code()) { return Err(error); }
    let (progress, result) = parsed.map_err(|e| if matches!(e, ClientError::NoResponse) { ClientError::InvalidResponse } else { e })?;
    written?;
    let success = status.success() && result.get("ok").and_then(Value::as_bool) == Some(true);
    Ok(HelperOutcome { progress, result, success })
}
/// Temporarily return the terminal to its normal screen for system authorization.
pub fn call(wrapper: Wrapper, verb: &str, request: &Value) -> Result<HelperOutcome, ClientError> {
    if !wrapper.accepts(verb) { return Err(ClientError::InvalidInput); }
    disable_raw_mode().map_err(ClientError::Terminal)?;
    if let Err(e) = execute!(io::stdout(), LeaveAlternateScreen) {
        let _ = enable_raw_mode(); return Err(ClientError::Terminal(e));
    }
    let outcome = run("/usr/bin/pkexec", wrapper, verb, request);
    let screen = execute!(io::stdout(), EnterAlternateScreen);
    let raw = enable_raw_mode();
    screen.map_err(ClientError::Terminal)?;
    raw.map_err(ClientError::Terminal)?;
    outcome
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn parses_protocol_and_rejects_bad_streams() {
        let input = b"{\"type\":\"progress\",\"msg\":\"working\"}\n{\"type\":\"result\",\"ok\":true,\"code\":\"ok\",\"detail\":{}}\n";
        let (p, r) = parse_output(&input[..]).unwrap();
        assert_eq!(p.len(), 1); assert_eq!(r["ok"], true);
        assert!(parse_output(&b"{\"type\":\"other\"}\n"[..]).is_err());
        assert!(matches!(parse_output(&vec![b'x'; LIMIT + 1][..]), Err(ClientError::ResponseTooLarge)));
    }
    #[test] fn maps_exit_codes() {
        assert!(matches!(exit_error(Some(75)), Some(ClientError::PlanDrift)));
        assert!(matches!(exit_error(Some(126)), Some(ClientError::AuthCancelled)));
        assert!(matches!(exit_error(Some(127)), Some(ClientError::AuthFailed)));
        assert!(exit_error(Some(1)).is_none());
    }
    #[test] fn injected_executable_is_used_only_by_test() {
        // /usr/bin/false is a fixed, harmless executable; it ignores the wrapper arguments.
        let result = run("/usr/bin/false", Wrapper::Apps, "install", &serde_json::json!({}));
        assert!(matches!(result, Err(ClientError::InvalidResponse)));
    }
}
