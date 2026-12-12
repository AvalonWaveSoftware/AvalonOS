//! Private, bounded subprocess protocol for the Python pwquality adapter.

use std::env;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use serde_json::{Value, json};

const RESPONSE_LIMIT: u64 = 4096;
const TIMEOUT: Duration = Duration::from_secs(5);

/// Kill the helper's group as well as the child, then reap the direct child.
fn stop(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        let _ = killpg(Pid::from_raw(pid), Signal::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// A policy rejection is displayable; a protocol failure must stop setup.
#[derive(Debug)]
pub enum QualityError {
    Rejected(String),
    Fatal,
}

/// Check a password without passing it through argv, environment or files.
pub fn check(user: &str, kind: &str, password: &[u8]) -> Result<(), QualityError> {
    let test = env::var("AVALONOS_TEST_HOOKS").as_deref() == Ok("1");
    let helper = if test {
        env::var("AVALONOS_PWQUALITY_HELPER")
            .unwrap_or_else(|_| "/usr/libexec/avalonos/pwquality-check".into())
    } else {
        "/usr/libexec/avalonos/pwquality-check".into()
    };
    check_at(&helper, user, kind, password, test)
}

/// Run one request using the selected helper path, with strict response limits.
pub fn check_at(
    helper: &str,
    user: &str,
    kind: &str,
    password: &[u8],
    test: bool,
) -> Result<(), QualityError> {
    check_at_timed(helper, user, kind, password, test, TIMEOUT)
}

/// Same protocol as [`check_at`], with a caller-chosen deadline.
///
/// Production setup must keep [`TIMEOUT`] (5s) so a hung helper fails closed.
/// Protocol unit tests that are not asserting that bound pass a longer deadline
/// so a loaded `%check` (parallel rustc and other test binaries) cannot make a
/// correct helper look like a timeout.
pub fn check_at_timed(
    helper: &str,
    user: &str,
    kind: &str,
    password: &[u8],
    test: bool,
    timeout: Duration,
) -> Result<(), QualityError> {
    let mut command = Command::new(helper);
    command
        .env_clear()
        .env("LANG", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if test {
        command.env("AVALONOS_TEST_HOOKS", "1");
        if let Ok(path) = env::var("AVALONOS_PWQUALITY_CONF") {
            command.env("AVALONOS_PWQUALITY_CONF", path);
        }
    }
    let mut child = command.spawn().map_err(|_| QualityError::Fatal)?;
    let Some(mut input) = child.stdin.take() else {
        stop(&mut child);
        return Err(QualityError::Fatal);
    };
    let header = json!({"user": user, "check": kind}).to_string();
    let mut request = Vec::with_capacity(header.len() + 1 + password.len());
    request.extend_from_slice(header.as_bytes());
    request.push(b'\n');
    request.extend_from_slice(password);
    let written = input.write_all(&request);
    request.fill(0);
    drop(input);
    if written.is_err() {
        stop(&mut child);
        return Err(QualityError::Fatal);
    }
    let Some(output) = child.stdout.take() else {
        stop(&mut child);
        return Err(QualityError::Fatal);
    };
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = output.take(RESPONSE_LIMIT + 1).read_to_end(&mut bytes);
        let _ = tx.send((result, bytes));
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                stop(&mut child);
                return Err(QualityError::Fatal);
            }
        }
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    let Ok((Ok(_), mut bytes)) = rx.recv_timeout(remaining) else {
        stop(&mut child);
        return Err(QualityError::Fatal);
    };
    if bytes.len() > RESPONSE_LIMIT as usize
        || !bytes.ends_with(b"\n")
        || bytes[..bytes.len() - 1].contains(&b'\n')
    {
        bytes.fill(0);
        return Err(QualityError::Fatal);
    }
    if !password.is_empty() && bytes.windows(password.len()).any(|window| window == password) {
        bytes.fill(0);
        return Err(QualityError::Fatal);
    }
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return Err(QualityError::Fatal);
    };
    let Some(object) = value.as_object() else {
        return Err(QualityError::Fatal);
    };
    if status.code() == Some(0)
        && object.len() == 1
        && object.get("ok") == Some(&Value::Bool(true))
    {
        return Ok(());
    }
    if status.code() == Some(1)
        && object.len() == 2
        && object.get("ok") == Some(&Value::Bool(false))
    {
        if let Some(message) = object.get("error").and_then(Value::as_str) {
            let contains_password = message
                .as_bytes()
                .windows(password.len().max(1))
                .any(|window| window == password);
            if !message.is_empty()
                && message.is_ascii()
                && message.bytes().all(|byte| (32..=126).contains(&byte))
                && !contains_password
            {
                return Err(QualityError::Rejected(message.to_owned()));
            }
        }
    }
    Err(QualityError::Fatal)
}
