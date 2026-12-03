//! Test diagnostics and the JSON driver's secret boundaries in a subprocess.
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

fn drive(request: &Value) -> (Value, String) {
    let temporary = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_net-menu-parity"))
        .env("XDG_RUNTIME_DIR", temporary.path())
        .env("XDG_STATE_HOME", temporary.path())
        .env("HOME", temporary.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(request.to_string().as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    (serde_json::from_slice(&output.stdout).unwrap(), String::from_utf8(output.stderr).unwrap())
}

#[test]
fn failed_delete_reports_the_original_prefix() {
    let (answer, stderr) = drive(&json!({
        "fn": "delete_connection",
        "args": ["12345678-1234-1234-1234-123456789abc"],
        "fake_runner": [{"argv_prefix": ["nmcli", "connection", "delete"], "rc": 1}]
    }));
    assert!(answer["ok"].is_null());
    assert!(stderr.contains("avalonos-net-menu: connection delete failed"));
}

#[test]
fn eap_refusal_is_silent_and_does_not_leak_secret() {
    let value = format!("public-test-eap-{}!", "password");
    let (answer, stderr) = drive(&json!({
        "fn": "connect_libreswan", "args": ["uuid"],
        "kwargs": {"password": &value}, "fake_runner": []
    }));
    assert!(stderr.is_empty());
    assert_eq!(answer["argv_log"], json!([]));
    assert!(!answer.to_string().contains(&value));
    assert_eq!(answer["ok"][0], false);
}
