#[path = "../registrar.rs"]
mod registrar;

fn main() {
    if registrar::run().is_err() {
        eprintln!("polkit agent failed");
        std::process::exit(1);
    }
}
