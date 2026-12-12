use std::io::{self, Write};
use std::path::Path;
use dnf_config_scan::{scan_with, DnfRunner};

fn main() {
    let report = scan_with(&DnfRunner, Path::new("/"));
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for f in &report.findings {
        let line = serde_json::json!({"id": f.id, "severity": f.severity, "file": f.file, "key": f.key, "expected": f.expected, "actual": f.actual});
        if writeln!(out, "{line}").is_err() { std::process::exit(2); }
    }
    if writeln!(out, "{}", serde_json::json!({"SCAN_RESULT": report.result})).is_err() || out.flush().is_err() { std::process::exit(2); }
    std::process::exit(report.exit_code());
}
