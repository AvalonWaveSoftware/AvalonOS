use crate::backend::RestartStatus;
use std::{process::{Command, Stdio}, time::Duration};
fn hook(name: &str, default: &str) -> String {
    #[cfg(any(test, feature = "test-hooks", avalonos_test_hooks))]
    if crate::test_hooks_enabled() { if let Ok(s) = std::env::var(name) { if !s.is_empty() { return s; } } }
    default.into()
}
pub fn parse_restart(stdout: &str, rc: i32) -> RestartStatus {
    let Ok(data) = serde_json::from_str::<serde_json::Value>(stdout) else {
        return RestartStatus { error: format!("needs-restarting gave no JSON (rc={rc})"), ..Default::default() };
    };
    if rc != 0 && rc != 1 { return RestartStatus { error: format!("needs-restarting failed (rc={rc})"), ..Default::default() }; }
    if !data.is_array() { return RestartStatus { error: "needs-restarting returned invalid JSON data".into(), ..Default::default() }; }
    let mut status = RestartStatus::default();
    if let Some(entries) = data.as_array() { for entry in entries {
        if entry.get("type").and_then(|v| v.as_str()) == Some("reboot") && entry.get("reboot_required").and_then(|v| v.as_bool()) == Some(true) {
            status.reboot_required = true;
            if let Some(packages) = entry.get("packages").and_then(|v| v.as_array()) { for p in packages {
                let name = if p.is_object() { p.get("name").unwrap_or(&serde_json::Value::Null) } else { p };
                let name = match name { serde_json::Value::String(s) => s.clone(), serde_json::Value::Null | serde_json::Value::Bool(false) => String::new(), _ => name.to_string() };
                if !name.is_empty() && !status.reasons.contains(&name) { status.reasons.push(name); }
            } }
        }
    } }
    status
}
pub fn check_restart() -> RestartStatus {
    match crate::process::run(Command::new(hook("AVALONOS_DNF5", "/usr/bin/dnf5")).args(["-q", "--disablerepo=*", "needs-restarting", "--json"]), Duration::from_secs(60)) {
        Ok(out) => parse_restart(&out.stdout, out.code),
        Err(e) => RestartStatus { error: format!("needs-restarting failed: {e}"), ..Default::default() },
    }
}
pub fn notify_reboot(_status: &RestartStatus) {
    let _ = Command::new(hook("AVALONOS_NOTIFY_HELPER", "/usr/libexec/avalonos/update-center-notify")).env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_restart_check_is_unknown() {
        assert!(!parse_restart("", 1).error.is_empty());
        assert!(!parse_restart("", 0).error.is_empty());
        assert!(!parse_restart("[]", -1).error.is_empty());
        assert!(!parse_restart("[]", 2).error.is_empty());
        assert!(!parse_restart("{}", 0).error.is_empty());
        assert!(parse_restart("[]", 0).error.is_empty());
    }
}
