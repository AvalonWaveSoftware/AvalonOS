//! Bounded client for the privileged Software Center wrappers.
use std::{env, ffi::OsString, io::{self, BufRead, BufReader, Read, Write},
    process::{Child, Command, Stdio},
    sync::{atomic::{AtomicBool, Ordering}, mpsc}, thread, time::{Duration, Instant}};
use crossterm::{cursor::{Hide, Show}, event::{DisableMouseCapture, EnableMouseCapture}, execute,
    terminal::{Clear, ClearType, disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen}};
use serde::Deserialize;
use serde_json::{json, Value};

static NEEDS_FULL_REDRAW: AtomicBool = AtomicBool::new(false);

/// Mark that the terminal left and re-entered the alternate screen so the
/// terminal-owner loop clears ratatui's diff buffer and forces a full repaint.
pub fn mark_needs_full_redraw() {
    NEEDS_FULL_REDRAW.store(true, Ordering::SeqCst);
}

/// Consume the pending full-redraw flag on the terminal-owner path.
pub fn take_needs_full_redraw() -> bool {
    NEEDS_FULL_REDRAW.swap(false, Ordering::SeqCst)
}

const LIMIT: usize = 1024 * 1024;
const LINES: usize = 10_000;
const CALL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
#[derive(Clone, Copy, Debug)]
pub enum Wrapper { Apps, Docs, UpdateAll, Source, CoreSource, AutoUpdate, UpdateList }
impl Wrapper {
    fn path(self) -> &'static str { match self {
        Self::Apps => "/usr/libexec/avalonos/sc-apps", Self::Docs => "/usr/libexec/avalonos/sc-docs",
        Self::UpdateAll => "/usr/libexec/avalonos/sc-update-all", Self::Source => "/usr/libexec/avalonos/sc-source",
        Self::CoreSource => "/usr/libexec/avalonos/sc-core-source",
        Self::AutoUpdate => "/usr/libexec/avalonos/sc-autoupdate",
        Self::UpdateList => "/usr/libexec/avalonos/sc-update-list",
    } }
    fn accepts(self, verb: &str) -> bool { match self {
        Self::Apps => ["install", "remove", "update", "undo"].contains(&verb),
        Self::Docs => ["docs-restore", "docs-undo", "docs-default", "docs-state", "repair-dnf-config"].contains(&verb),
        Self::UpdateAll => ["update-all", "update-all-plan"].contains(&verb),
        Self::Source => ["repo-list", "repo-add", "repo-edit", "repo-remove", "repo-enable", "repo-disable", "repo-undo", "remote-list", "remote-add", "remote-remove", "flathub-readd"].contains(&verb),
        Self::CoreSource => ["core-on", "core-off"].contains(&verb),
        Self::AutoUpdate => ["autoupdate-state", "autoupdate-set", "autoupdate-reset"].contains(&verb),
        Self::UpdateList => verb == "list-updates",
    } }
}
#[cfg(test)]
mod verb_tests {
    use super::Wrapper;

    // Only collect a literal immediately following the wrapper argument. Dynamic
    // expressions and wrapper references in unrelated tests are not literals.
    fn literals<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
        let marker = format!("Wrapper::{name}");
        source.match_indices(&marker).filter_map(|(pos, _)| {
            let tail = &source[pos + marker.len()..];
            let after_comma = tail.trim_start().strip_prefix(',')?;
            let before_literal = after_comma.trim_start();
            let offset = tail.len() - before_literal.len();
            if offset > 20 { return None; }
            let quoted = before_literal.strip_prefix('"')?;
            let end = quoted.find('"')?;
            Some(&quoted[..end])
        }).collect()
    }

    #[test]
    fn core_helper_accept_check_matches_client() {
        let helper = include_str!("../../sc-helper/src/bin/sc-core-source.rs");
        let check = helper.lines().find(|line| line.contains("matches!(args[1].as_str()"))
            .expect("core helper must check its verb");
        assert!(check.contains("\"core-on\""));
        assert!(check.contains("\"core-off\""));
        assert!(!helper.contains("\"core-source-enable\""));
        assert!(!helper.contains("\"core-source-disable\""));
    }

    #[test]
    fn gui_literal_verbs_are_accepted() {
        let sources = include_str!("ui/tab_sources.rs");
        let files = [include_str!("ui/tab_installed.rs"), include_str!("ui/review.rs"),
            include_str!("ui/docs_dialog.rs"), include_str!("ui/settings.rs"),
            include_str!("ui/update_all.rs"), sources];
        for (name, wrapper) in [("CoreSource", Wrapper::CoreSource), ("Source", Wrapper::Source),
            ("Apps", Wrapper::Apps), ("Docs", Wrapper::Docs), ("UpdateAll", Wrapper::UpdateAll),
            ("AutoUpdate", Wrapper::AutoUpdate)] {
            let mut count = 0;
            for file in files {
                for verb in literals(file, name) {
                    count += 1;
                    assert!(wrapper.accepts(verb), "{name} rejects GUI verb {verb}");
                }
            }
            assert!(count > 0, "no GUI literals found for {name}");
        }
        assert_eq!(literals(sources, "CoreSource"), ["core-off", "core-on"]);
        assert!(!literals(sources, "Source").is_empty());
        let mut autoupdate = literals(include_str!("ui/settings.rs"), "AutoUpdate");
        autoupdate.sort();
        autoupdate.dedup();
        assert_eq!(autoupdate, ["autoupdate-reset", "autoupdate-set", "autoupdate-state"]);
    }

    #[test]
    fn extractor_ignores_expressions_and_distant_literals() {
        let input = "Wrapper::Source, \"repo-edit\"; Wrapper::Source, verb, json!({\"name\": 1}); \
            Wrapper::Source, if enabled { \"repo-enable\" }; Wrapper::Source,                     \"too-far\"";
        assert_eq!(literals(input, "Source"), ["repo-edit"]);
    }

    #[test]
    fn core_source_accepts_only_current_verbs() {
        for verb in ["core-on", "core-off"] { assert!(Wrapper::CoreSource.accepts(verb)); }
        for verb in ["", "core-source-enable", "core-source-disable", "core", "core-ON", "core-on ", "repo-enable"] {
            assert!(!Wrapper::CoreSource.accepts(verb), "unexpectedly accepted {verb}");
        }
    }

    #[test]
    fn autoupdate_accepts_only_current_verbs() {
        assert_eq!(Wrapper::AutoUpdate.path(), "/usr/libexec/avalonos/sc-autoupdate");
        for verb in ["autoupdate-state", "autoupdate-set", "autoupdate-reset"] {
            assert!(Wrapper::AutoUpdate.accepts(verb));
        }
        for verb in ["", "autoupdate", "autoupdate-run", "autoupdate-STATE", "autoupdate-set ", "docs-state", "reboot"] {
            assert!(!Wrapper::AutoUpdate.accepts(verb), "unexpectedly accepted {verb}");
        }
    }
}
#[derive(Debug)]
pub struct HelperOutcome { pub progress: Vec<Value>, pub result: Value, pub success: bool }
#[derive(Debug)]
pub enum ClientError { InvalidInput, Io(io::Error), InvalidResponse, NoResponse, ResponseTooLarge, PlanDrift, AuthCancelled, AuthFailed, Timeout, Terminal(io::Error) }
impl From<io::Error> for ClientError { fn from(e: io::Error) -> Self { Self::Io(e) } }
impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "Invalid helper request.",
            Self::Io(_) => "Could not communicate with the helper.",
            Self::InvalidResponse => "The helper returned an invalid response.",
            Self::NoResponse => "The helper returned no response.",
            Self::ResponseTooLarge => "The helper response exceeded the size limit.",
            Self::PlanDrift => "The plan changed; review it again.",
            Self::AuthCancelled => "Authentication was cancelled.",
            Self::AuthFailed => "Authentication failed.",
            Self::Timeout => "The helper did not finish in time and may still be running. Check History before trying again.",
            Self::Terminal(_) => "Could not restore the terminal.",
        })
    }
}
impl std::error::Error for ClientError {}

/// Describe an operation without implying that a timed-out helper stopped.
pub fn describe(action: &str, error: &ClientError) -> String {
    let suffix = match error {
        ClientError::Timeout => ": the helper may still be running. Check History before trying again.".to_owned(),
        ClientError::AuthCancelled => ": authentication was cancelled.".to_owned(),
        _ => format!(" failed: {error}"),
    };
    let action_limit = 240usize.saturating_sub(suffix.chars().count());
    let clean_action: String = action.chars().filter(|c| !c.is_control()).take(action_limit).collect();
    format!("{clean_action}{suffix}").chars().take(240).collect()
}

fn valid_dbus_address(value: &str, runtime_dir: &str) -> bool {
    let Some(path) = value.strip_prefix("unix:path=")
        .or_else(|| value.strip_prefix("unix:abstract=")) else { return false };
    let Some(rest) = path.strip_prefix(runtime_dir)
        .and_then(|suffix| suffix.strip_prefix('/')) else { return false };
    !rest.is_empty()
        && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        && !path.split('/').any(|component| component == "." || component == "..")
}

fn valid_env(name: &str, value: &OsString) -> bool {
    let Some(s) = value.to_str() else { return false };
    if s.is_empty() || s.len() > 256 || s.chars().any(|c| c.is_control()) { return false; }
    match name {
        "DISPLAY" => s.bytes().all(|b| b.is_ascii_alphanumeric() || b".:_-[]".contains(&b)),
        "WAYLAND_DISPLAY" => !s.contains('/') && s != "." && s != ".." && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "XDG_RUNTIME_DIR" => s.starts_with('/') && !s.split('/').any(|p| p == ".." || p == "."),
        "DBUS_SESSION_BUS_ADDRESS" => {
            let runtime = env::var_os("XDG_RUNTIME_DIR")
                .filter(|dir| valid_env("XDG_RUNTIME_DIR", dir))
                .and_then(|dir| dir.into_string().ok())
                .unwrap_or_else(|| format!("/run/user/{}", nix::unistd::getuid()));
            valid_dbus_address(s, &runtime)
        },
        "XDG_SESSION_ID" => s.len() <= 16 && s.bytes().all(|b| b.is_ascii_alphanumeric()),
        _ => false,
    }
}
#[cfg(test)]
mod env_validation_tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn dbus_addresses() {
        // Run the assertions in a child so no test mutates the shared process environment.
        const MARKER: &str = "AVALON_TEST_ENV_VALIDATION_CHILD";
        if env::var_os(MARKER).is_none() {
            let exe = env::current_exe().unwrap();
            for (marker, runtime) in [("configured", "/run/user/1234"), ("fallback", "relative")] {
                let status = Command::new(&exe)
                    .arg("env_validation_tests::dbus_addresses")
                    .env(MARKER, marker).env("XDG_RUNTIME_DIR", runtime)
                    .status().unwrap();
                assert!(status.success(), "child test failed for {marker}");
            }
            return;
        }
        let runtime = if env::var_os(MARKER).as_deref() == Some(std::ffi::OsStr::new("configured")) {
            "/run/user/1234".to_owned()
        } else {
            format!("/run/user/{}", nix::unistd::getuid())
        };
        let check = |value: String| valid_env("DBUS_SESSION_BUS_ADDRESS", &OsString::from(value));
        for prefix in ["unix:path=", "unix:abstract="] {
            assert!(check(format!("{prefix}{runtime}/bus")));
            assert!(check(format!("{prefix}{runtime}/nested/a_B-9.sock")));
            for suffix in ["", "/", "/../bus", "/./bus", "/bus,other", "/bus;other",
                "/bus%20name", "/bus\nname", "/bus\0name", "/bus name", "/bus=other"] {
                assert!(!check(format!("{prefix}{runtime}{suffix}")), "accepted {suffix:?}");
            }
            assert!(!check(format!("{prefix}{runtime}extra/bus")));
            assert!(!check(format!("{prefix}/outside/bus")));
            assert!(!check(format!("{prefix}{runtime}/{}", "x".repeat(257))));
        }
        for value in ["", "tcp:host=localhost", "unixexec:path=/bin/true"] {
            assert!(!check(value.to_owned()));
        }
        assert!(!valid_env("DBUS_SESSION_BUS_ADDRESS", &OsString::from_vec(vec![0xff])));
    }

    #[test]
    fn session_ids() {
        for value in ["1", "abcXYZ09", "abcdefghijklmnop"] {
            assert!(valid_env("XDG_SESSION_ID", &OsString::from(value)));
        }
        for value in ["", "a/b", "a-b", "a b", "a\nb", "abcdefghijklmnopq"] {
            assert!(!valid_env("XDG_SESSION_ID", &OsString::from(value)), "accepted {value:?}");
        }
        assert!(!valid_env("XDG_SESSION_ID", &OsString::from_vec(vec![0xff])));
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
// Stop and reap only our direct child; the helper may have changed uid.
fn stop_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn run(program: &str, wrapper_path: &str, wrapper: Wrapper, verb: &str, request: &Value,
       timeout: Duration) -> Result<HelperOutcome, ClientError> {
    run_args(program, &[wrapper_path, verb], wrapper, verb, request, timeout)
}

fn run_args(program: &str, args: &[&str], wrapper: Wrapper, verb: &str, request: &Value,
            timeout: Duration) -> Result<HelperOutcome, ClientError> {
    if !wrapper.accepts(verb) { return Err(ClientError::InvalidInput); }
    let data = serde_json::to_vec(request).map_err(|_| ClientError::InvalidInput)?;
    if data.len() > LIMIT { return Err(ClientError::InvalidInput); }
    let started = Instant::now();
    let mut command = Command::new(program);
    command.args(args).env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    // pkexec needs these to locate the user's authentication agent. This is the
    // documented POS/ENV03-C deviation from the otherwise minimal environment.
    for name in ["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "XDG_SESSION_ID"] {
        if let Some(value) = env::var_os(name).filter(|v| valid_env(name, v)) { command.env(name, value); }
    }
    let mut child = command.spawn()?;
    let Some(mut stdin) = child.stdin.take() else { stop_child(&mut child); return Err(ClientError::InvalidResponse); };
    let Some(stdout) = child.stdout.take() else { stop_child(&mut child); return Err(ClientError::InvalidResponse); };
    let (write_tx, write_rx) = mpsc::channel();
    let writer = match thread::Builder::new().spawn(move || { let _ = write_tx.send(stdin.write_all(&data)); }) {
        Ok(handle) => handle,
        Err(error) => { stop_child(&mut child); return Err(ClientError::Io(error)); }
    };
    let (read_tx, read_rx) = mpsc::channel();
    let reader = match thread::Builder::new().spawn(move || { let _ = read_tx.send(parse_output(BufReader::new(stdout))); }) {
        Ok(handle) => handle,
        Err(error) => { stop_child(&mut child); return Err(ClientError::Io(error)); }
    };
    let mut written = None;
    let mut parsed = None;
    let mut status = None;
    loop {
        if started.elapsed() >= timeout {
            stop_child(&mut child);
            // A descendant could still hold a pipe; dropping a
            // JoinHandle detaches it so terminal restoration is never held hostage.
            return Err(ClientError::Timeout);
        }
        if written.is_none() {
            match write_rx.try_recv() {
                Ok(value) => written = Some(value),
                Err(mpsc::TryRecvError::Empty) => {},
                Err(mpsc::TryRecvError::Disconnected) => { stop_child(&mut child); return Err(ClientError::InvalidResponse); }
            }
        }
        if parsed.is_none() {
            match read_rx.try_recv() {
                Ok(value) => {
                    match value {
                        Err(ClientError::NoResponse) => parsed = Some(Err(ClientError::NoResponse)),
                        Err(error) => { stop_child(&mut child); return Err(error); },
                        Ok(output) => parsed = Some(Ok(output)),
                    }
                },
                Err(mpsc::TryRecvError::Empty) => {},
                Err(mpsc::TryRecvError::Disconnected) => { stop_child(&mut child); return Err(ClientError::InvalidResponse); }
            }
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(value) => status = value,
                Err(error) => { stop_child(&mut child); return Err(ClientError::Io(error)); }
            }
        }
        if status.is_some() && parsed.is_some() && written.is_some() { break; }
        thread::sleep(Duration::from_millis(10).min(timeout.saturating_sub(started.elapsed())));
    }
    // Both threads have sent their results and cannot block on their pipes now.
    if writer.join().is_err() || reader.join().is_err() { return Err(ClientError::InvalidResponse); }
    let status = status.ok_or(ClientError::InvalidResponse)?;
    if let Some(error) = exit_error(status.code()) { return Err(error); }
    let (progress, result) = parsed.ok_or(ClientError::InvalidResponse)?
        .map_err(|e| if matches!(e, ClientError::NoResponse) { ClientError::InvalidResponse } else { e })?;
    written.ok_or(ClientError::InvalidResponse)??;
    let success = status.success() && result.get("ok").and_then(Value::as_bool) == Some(true);
    Ok(HelperOutcome { progress, result, success })
}
/// Temporarily return the terminal to its normal screen for system authorization.
/// Callers must invoke this on the UI thread, never a worker thread: it owns the terminal.
pub fn call(wrapper: Wrapper, verb: &str, request: &Value) -> Result<HelperOutcome, ClientError> {
    if !wrapper.accepts(verb) { return Err(ClientError::InvalidInput); }
    disable_raw_mode().map_err(ClientError::Terminal)?;
    if let Err(e) = execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen, Show) {
        let _ = enable_raw_mode(); return Err(ClientError::Terminal(e));
    }
    let outcome = run("/usr/bin/pkexec", wrapper.path(), wrapper, verb, request, CALL_TIMEOUT);
    let screen = execute!(io::stdout(), EnterAlternateScreen, Clear(ClearType::All), Hide, EnableMouseCapture);
    let raw = enable_raw_mode();
    mark_needs_full_redraw();
    screen.map_err(ClientError::Terminal)?;
    raw.map_err(ClientError::Terminal)?;
    outcome
}

const LIST_DETAIL_MAX: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateListPackage {
    pub name: String,
    pub arch: String,
    pub installed_evr: String,
    pub available_evr: String,
    pub repo: String,
    pub action: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateListBody { count: usize, packages: Vec<UpdateListPackage> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateListEnvelope {
    #[serde(rename = "type")]
    kind: String,
    ok: bool,
    code: String,
    detail: UpdateListBody,
}

fn parse_update_list(outcome: &HelperOutcome) -> Result<Vec<UpdateListPackage>, ()> {
    if !outcome.success { return Err(()); }
    let detail = outcome.result.get("detail").ok_or(())?;
    if serde_json::to_vec(detail).map_err(|_| ())?.len() > LIST_DETAIL_MAX { return Err(()); }
    let envelope: UpdateListEnvelope = serde_json::from_value(outcome.result.clone()).map_err(|_| ())?;
    if envelope.kind != "result" || !envelope.ok || envelope.code != "ok" { return Err(()); }
    if envelope.detail.count != envelope.detail.packages.len() || envelope.detail.packages.len() > 200 { return Err(()); }
    let mut seen = std::collections::BTreeSet::new();
    for package in &envelope.detail.packages {
        if package.action != "upgrade" || package.name.is_empty() || package.arch.is_empty()
            || package.installed_evr.is_empty() || package.available_evr.is_empty() || package.repo.is_empty()
        { return Err(()); }
        if !seen.insert((package.name.clone(), package.arch.clone(), package.available_evr.clone())) { return Err(()); }
    }
    Ok(envelope.detail.packages)
}

/// Read-only update list. No terminal switch: this runs on the worker thread.
pub fn call_detached() -> Result<HelperOutcome, ClientError> {
    run("/usr/bin/pkexec", "/usr/libexec/avalonos/sc-update-list", Wrapper::UpdateList, "list-updates", &json!({}), Duration::from_secs(180))
}

pub fn query_update_list() -> Result<Vec<UpdateListPackage>, String> {
    match call_detached() {
        Ok(outcome) if !outcome.success => Err(outcome.result["detail"].as_str().unwrap_or("Update list helper failed").to_owned()),
        Ok(outcome) => parse_update_list(&outcome).map_err(|_| "Invalid update list response".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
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
        let result = run("/usr/bin/false", Wrapper::Apps.path(), Wrapper::Apps, "install", &serde_json::json!({}), Duration::from_secs(2));
        assert!(matches!(result, Err(ClientError::InvalidResponse)));
    }
    #[test] fn validates_agent_environment() {
        for name in ["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "XDG_SESSION_ID"] {
            match name {
                "DBUS_SESSION_BUS_ADDRESS" => assert!(valid_dbus_address("unix:path=/run/user/1000/bus", "/run/user/1000")),
                "XDG_SESSION_ID" => assert!(valid_env(name, &OsString::from("2"))),
                "XDG_RUNTIME_DIR" => assert!(valid_env(name, &OsString::from("/run/user/1000"))),
                _ => assert!(valid_env(name, &OsString::from("session-1"))),
            }
            assert!(!valid_env(name, &OsString::from("x".repeat(257))));
            assert!(!valid_env(name, &OsString::from("x\ny")));
        }
        assert!(!valid_env("XDG_RUNTIME_DIR", &OsString::from("relative")));
        assert!(!valid_env("XDG_RUNTIME_DIR", &OsString::from("/run/../tmp")));
        assert!(!valid_env("WAYLAND_DISPLAY", &OsString::from("../socket")));
        assert!(!valid_env("OTHER", &OsString::from("value")));
    }
    #[test] fn deadline_covers_open_pipes() {
        // The shell exits but its child holds stdout open; waiting only for the
        // direct process would leave the reader blocked. Shell use is test-only.
        let start = Instant::now();
        let result = run_args("/bin/sh", &["-c", "/bin/sleep 5 & exit 0"], Wrapper::Apps, "install",
            &serde_json::json!({}), Duration::from_millis(200));
        assert!(matches!(result, Err(ClientError::Timeout)));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    #[test] fn deadline_covers_blocked_request_writer() {
        let request = serde_json::json!({"data": "x".repeat(LIMIT / 2)});
        let start = Instant::now();
        let result = run_args("/bin/sh", &["-c", "exec /bin/sleep 5"], Wrapper::Apps, "install",
            &request, Duration::from_millis(200));
        assert!(matches!(result, Err(ClientError::Timeout)));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    #[test] fn update_list_accepts_only_its_verb() {
        assert_eq!(Wrapper::UpdateList.path(), "/usr/libexec/avalonos/sc-update-list");
        assert!(Wrapper::UpdateList.accepts("list-updates"));
        for verb in ["", "update-all", "update-all-plan", "list-updates ", "LIST-UPDATES", "install"] {
            assert!(!Wrapper::UpdateList.accepts(verb), "unexpectedly accepted {verb}");
            let result = run("/usr/bin/false", "/usr/libexec/avalonos/sc-update-list", Wrapper::UpdateList, verb, &json!({}), Duration::from_secs(2));
            assert!(matches!(result, Err(ClientError::InvalidInput)));
        }
    }
    #[test] fn update_list_deadline_is_timeout() {
        let start = Instant::now();
        let result = run_args("/bin/sh", &["-c", "/bin/sleep 5 & exit 0"], Wrapper::UpdateList, "list-updates", &json!({}), Duration::from_millis(200));
        assert!(matches!(result, Err(ClientError::Timeout)));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    fn listed(detail: Value, success: bool) -> HelperOutcome {
        HelperOutcome { progress: vec![], success, result: json!({"type":"result","ok":success,"code":"ok","detail":detail}) }
    }
    fn openssl_detail() -> Value {
        json!({"count":1,"packages":[{"name":"openssl-libs","arch":"x86_64","installed_evr":"1:3.5.1-1.fc44","available_evr":"1:3.5.1-3.fc44","repo":"updates","action":"upgrade"}]})
    }
    #[test] fn update_list_parse_is_strict() {
        let ok = parse_update_list(&listed(openssl_detail(), true)).unwrap();
        assert_eq!(ok[0].available_evr, "1:3.5.1-3.fc44");
        assert_eq!(ok[0].action, "upgrade");
        let mut extra = openssl_detail();
        extra["extra"] = json!(1);
        assert!(parse_update_list(&listed(extra, true)).is_err());
        let mut count = openssl_detail();
        count["count"] = json!(2);
        assert!(parse_update_list(&listed(count, true)).is_err());
        let mut action = openssl_detail();
        action["packages"][0]["action"] = json!("install");
        assert!(parse_update_list(&listed(action, true)).is_err());
        let mut dup = openssl_detail();
        let first = dup["packages"][0].clone(); dup["packages"].as_array_mut().unwrap().push(first);
        dup["count"] = json!(2);
        assert!(parse_update_list(&listed(dup, true)).is_err());
        assert!(parse_update_list(&listed(openssl_detail(), false)).is_err());
        let mut envelope = listed(openssl_detail(), true);
        envelope.result["bonus"] = json!(1);
        assert!(parse_update_list(&envelope).is_err());
        let huge = json!({"count":1,"packages":[{"name":"n".repeat(70_000),"arch":"x86_64","installed_evr":"1","available_evr":"2","repo":"updates","action":"upgrade"}]});
        assert!(parse_update_list(&listed(huge, true)).is_err());
    }
    #[test] fn auth_errors_are_short_fixed_text() {
        assert_eq!(ClientError::AuthCancelled.to_string(), "Authentication was cancelled.");
        assert_eq!(ClientError::AuthFailed.to_string(), "Authentication failed.");
        assert_eq!(ClientError::Timeout.to_string(), "The helper did not finish in time and may still be running. Check History before trying again.");
        assert_eq!(ClientError::Io(io::Error::other("secret\x1b[31m")).to_string(),
            "Could not communicate with the helper.");
    }
    #[test] fn full_redraw_flag_sets_and_consumes_once() {
        let _ = take_needs_full_redraw();
        assert!(!take_needs_full_redraw());
        mark_needs_full_redraw();
        assert!(take_needs_full_redraw());
        assert!(!take_needs_full_redraw());
    }

}

#[cfg(test)]
mod timeout_tests {
    use super::*;

    #[test]
    fn timeout_text_is_honest() {
        let text = ClientError::Timeout.to_string();
        assert!(text.contains("may still be running"));
        assert!(!text.contains("failed"));
    }

    #[test]
    fn describes_every_error_variant() {
        let errors = [
            ClientError::InvalidInput, ClientError::Io(io::Error::other("private")),
            ClientError::InvalidResponse, ClientError::NoResponse, ClientError::ResponseTooLarge,
            ClientError::PlanDrift, ClientError::AuthCancelled, ClientError::AuthFailed,
            ClientError::Timeout, ClientError::Terminal(io::Error::other("private")),
        ];
        for error in &errors {
            let expected = match error {
                ClientError::Timeout => "Installation: the helper may still be running. Check History before trying again.".to_owned(),
                ClientError::AuthCancelled => "Installation: authentication was cancelled.".to_owned(),
                _ => format!("Installation failed: {error}"),
            };
            assert_eq!(describe("Installation", error), expected);
        }
        assert_eq!(describe("In\nstall\u{1b}ation", &ClientError::AuthCancelled),
            "Installation: authentication was cancelled.");
        let long = describe(&"é".repeat(300), &ClientError::Timeout);
        assert_eq!(long.chars().count(), 240);
        assert!(long.ends_with("Check History before trying again."));
    }

    #[test]
    fn child_inherits_callers_process_group() {
        // Fixed shell script is test-only: drain stdin first so the request writer
        // cannot race child exit with EPIPE, then emit a valid helper response.
        let script = "cat >/dev/null; pgid=$(/bin/ps -o pgid= -p $$); printf '{\"type\":\"result\",\"ok\":true,\"code\":\"ok\",\"detail\":\"%s\"}\\n' \"$pgid\"";
        let outcome = run_args("/bin/sh", &["-c", script], Wrapper::Apps, "install",
            &serde_json::json!({}), Duration::from_secs(2)).unwrap();
        let pgid: i32 = outcome.result["detail"].as_str().unwrap().trim().parse().unwrap();
        assert_eq!(pgid, nix::unistd::getpgrp().as_raw());
    }

    #[test]
    fn child_inherits_callers_process_group_drains_large_request() {
        // B24 regression: draining stdin prevents BrokenPipe even when the request
        // exceeds the kernel pipe buffer and the child would otherwise exit first.
        let script = "cat >/dev/null; pgid=$(/bin/ps -o pgid= -p $$); printf '{\"type\":\"result\",\"ok\":true,\"code\":\"ok\",\"detail\":\"%s\"}\\n' \"$pgid\"";
        let request = serde_json::json!({"data": "x".repeat(LIMIT / 2)});
        let outcome = run_args("/bin/sh", &["-c", script], Wrapper::Apps, "install",
            &request, Duration::from_secs(5)).unwrap();
        let pgid: i32 = outcome.result["detail"].as_str().unwrap().trim().parse().unwrap();
        assert_eq!(pgid, nix::unistd::getpgrp().as_raw());
    }

    #[test]
    fn stop_child_kills_and_reaps_direct_child() {
        let mut child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        stop_child(&mut child);
        let status = child.try_wait().unwrap().expect("child must be reaped");
        assert!(!status.success());
    }
}
