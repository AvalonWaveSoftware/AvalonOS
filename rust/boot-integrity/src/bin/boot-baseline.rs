#[path = "../baseline.rs"]
mod baseline;

fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 2 { eprintln!("usage: boot-baseline init|pre|post|verify"); std::process::exit(2); }
    let verb = args[1].to_str().unwrap_or("");
    if !matches!(verb, "init" | "pre" | "post" | "verify") {
        eprintln!("usage: boot-baseline init|pre|post|verify"); std::process::exit(2);
    }
    let result = baseline::run(std::path::Path::new("/"), verb);
    match result {
        Ok(code) => std::process::exit(code),
        Err(e) => { eprintln!("boot-baseline: {e}"); std::process::exit(if matches!(verb, "pre" | "post") { 0 } else { 2 }); }
    }
}
