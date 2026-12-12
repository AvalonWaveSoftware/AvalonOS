#[path = "../src/quality.rs"]
mod quality;
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use quality::{check_at, check_at_timed, QualityError};

// Tests in this binary run in parallel threads. Writing a helper script while
// another thread forks lets the child inherit the open write fd, so exec of the
// script can fail with ETXTBSY. Serialize write+exec to keep the test exact.
static HELPER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

// Production check_at uses a 5s fail-closed bound. That is too tight for a
// correct helper under a loaded rpmbuild %check (parallel rustc and cargo
// tests). Protocol cases that are not asserting the bound use a longer
// deadline; the hung-helper case still uses the production 5s timeout.
const PROTOCOL_TIMEOUT: Duration = Duration::from_secs(60);
const PRODUCTION_TIMEOUT: Duration = Duration::from_secs(5);

fn run_timed(script: &str, secret: &[u8], timeout: Duration) -> Result<(), QualityError> {
    let _guard = HELPER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("helper");
    let mut file = File::create(&path).unwrap();
    write!(file, "#!/bin/sh\n{script}\n").unwrap();
    file.sync_all().unwrap();
    drop(file);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    check_at_timed(path.to_str().unwrap(), "root", "root", secret, false, timeout)
}

fn run(script: &str, secret: &[u8]) -> Result<(), QualityError> {
    run_timed(script, secret, PROTOCOL_TIMEOUT)
}

fn fixture() -> Vec<u8> {
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    format!("synthetic-{stamp}").into_bytes()
}

#[test]
fn accepts_only_valid_response() {
    let secret = fixture();
    run("cat >/dev/null; printf '{\"ok\":true}\\n'", &secret)
        .expect("accepted a valid helper response");
    assert!(matches!(run("printf 'not json\\n'", &secret), Err(QualityError::Fatal)));
    assert!(matches!(run("printf '{\"ok\":true}\\nextra\\n'", &secret), Err(QualityError::Fatal)));
    assert!(matches!(run("yes x | head -c 5000", &secret), Err(QualityError::Fatal)));
}

#[test]
fn rejects_policy_failure_without_echoing_password() {
    let secret = fixture();
    let result = run("cat >/dev/null; printf '{\"ok\":false,\"error\":\"too short\"}\\n'; exit 1", &secret);
    assert!(matches!(result, Err(QualityError::Rejected(ref message)) if message == "too short"));
    let result = run("IFS= read -r header; IFS= read -r secret || :; printf '{\"ok\":false,\"error\":\"%s\"}\\n' \"$secret\"; exit 1", &secret);
    assert!(matches!(result, Err(QualityError::Fatal)));
}

#[test]
fn missing_and_hung_helper_fail_closed() {
    let secret = fixture();
    let _guard = HELPER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert!(matches!(check_at("/nonexistent/avalonos-helper", "root", "root", &secret, false), Err(QualityError::Fatal)));
    drop(_guard);
    assert!(matches!(
        run_timed("cat >/dev/null; exec sleep 20", &secret, PRODUCTION_TIMEOUT),
        Err(QualityError::Fatal)
    ));
}
