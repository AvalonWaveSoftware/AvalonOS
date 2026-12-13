use std::io;
use std::path::Path;
use dnf_config_scan::{scan_with_diagnosis, write_scan_output, DnfRunner};

fn main() {
    let mut args = std::env::args_os().skip(1);
    let diagnose = match (args.next(), args.next()) {
        (None, None) => false,
        (Some(arg), None) if arg == "--diagnose" => true,
        _ => { eprintln!("usage: dnf-config-scan [--diagnose]"); std::process::exit(2); }
    };
    let (report, diagnostic) = scan_with_diagnosis(&DnfRunner, Path::new("/"));
    let code = report.exit_code();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if write_scan_output(&mut out, diagnose, &report, diagnostic).is_err() { std::process::exit(2); }
    std::process::exit(code);
}
