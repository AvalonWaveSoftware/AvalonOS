#[path = "../prompt.rs"]
mod prompt;

fn main() {
    if let Err(error) = prompt::run() {
        eprintln!("authentication prompt failed: {error}");
        std::process::exit(1);
    }
}
