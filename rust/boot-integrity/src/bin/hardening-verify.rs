#[path = "../verify.rs"]
mod verify;

fn main() {
    if let Err(error) = verify::run(std::path::Path::new("/"), &verify::SystemRunner) {
        eprintln!("hardening verification failed: {error}");
        std::process::exit(1);
    }
}
