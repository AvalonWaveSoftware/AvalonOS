#[path = "../verify.rs"]
mod verify;

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--scan-gate" {
        match verify::scan(&verify::SystemRunner) {
            Ok(state) => println!("dnf config scan: {state}"),
            Err(_) => {
                println!("dnf config scan: failed");
                std::process::exit(1);
            }
        }
        return;
    }
    let result = if args.is_empty() {
        verify::run(std::path::Path::new("/"), &verify::SystemRunner)
    } else if args.len() == 1 && args[0] == "--write-marker" {
        boot_integrity::marker::write(std::path::Path::new("/"))
    } else {
        Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid arguments"))
    };
    if let Err(error) = result {
        eprintln!("hardening verification failed: {error}");
        std::process::exit(1);
    }
}
