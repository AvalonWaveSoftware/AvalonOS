#[path = "../recovery.rs"]
mod recovery;

fn main() {
    if let Err(e) = recovery::run() {
        eprintln!("hardening-recovery: {}", recovery::display_safe(&e.to_string()));
        std::process::exit(1);
    }
}
