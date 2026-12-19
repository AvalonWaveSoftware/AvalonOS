#[path = "../recovery.rs"]
mod recovery;

fn main() {
    if let Err(e) = recovery::run() {
        for line in recovery::bounded_display([format!("hardening-recovery: {e}").as_str()]) { eprintln!("{line}"); }
        std::process::exit(recovery::exit_code(&e));
    }
}
