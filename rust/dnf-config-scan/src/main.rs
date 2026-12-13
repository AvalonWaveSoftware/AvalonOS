use std::io::{self, Write};
use std::path::Path;
use dnf_config_scan::{scan_with_diagnosis, DnfRunner};

fn main() {
    let mut args = std::env::args_os().skip(1);
    let diagnose = match (args.next(), args.next()) {
        (None, None) => false,
        (Some(arg), None) if arg == "--diagnose" => true,
        _ => { eprintln!("usage: dnf-config-scan [--diagnose]"); std::process::exit(2); }
    };
    let (report, diagnostic) = scan_with_diagnosis(&DnfRunner, Path::new("/"));
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if diagnose {
        if let Some(diag) = diagnostic {
            let line = serde_json::json!({"diagnose": {"step": diag.step, "reason": diag.reason}});
            if writeln!(out, "{line}").is_err() { std::process::exit(2); }
        }
    }
    for f in &report.findings {
        let line = serde_json::json!({"id": f.id, "severity": f.severity, "file": f.file, "key": f.key, "expected": f.expected, "actual": f.actual});
        if writeln!(out, "{line}").is_err() { std::process::exit(2); }
    }
    if writeln!(out, "{}", serde_json::json!({"SCAN_RESULT": report.result})).is_err() || out.flush().is_err() { std::process::exit(2); }
    std::process::exit(report.exit_code());
}
