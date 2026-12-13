#[path = "../core.rs"] mod core;
#[path = "../updateall.rs"] mod updateall;

fn main() {
    let caller = match core::privileged_entry() {
        Ok(caller) => caller,
        Err(_) => { core::result(false, "unauthorized", serde_json::json!("Caller authorization failed")); std::process::exit(core::EXIT_FAIL); }
    };
    let args: Vec<String> = std::env::args().collect();
    let code = if args.len() != 2 { core::result(false, "invalid-input", serde_json::json!("Expected one verb")); core::EXIT_INVALID }
    else { updateall::dispatch(&core::SystemRunner, std::path::Path::new("/"), caller.uid, &args[1]) };
    std::process::exit(code);
}
