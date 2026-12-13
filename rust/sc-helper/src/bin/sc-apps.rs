#[path = "../core.rs"] mod core;
#[path = "../apps.rs"] mod apps;

fn main() {
    let caller = match core::privileged_entry() {
        Ok(caller) => caller,
        Err(_) => { core::result(false, "unauthorized", serde_json::json!("Caller authorization failed")); std::process::exit(core::EXIT_FAIL); }
    };
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 || !["install", "remove", "update", "undo"].contains(&args[1].as_str()) {
        core::result(false, "invalid-input", serde_json::json!("Unknown verb or arguments"));
        std::process::exit(core::EXIT_INVALID);
    }
    let request = match core::read_request::<apps::Request>(65536) {
        Ok(r) => r,
        Err(_) => { core::result(false, "invalid-input", serde_json::json!("Invalid request")); std::process::exit(core::EXIT_INVALID); }
    };
    let root = std::path::Path::new("/");
    let _lock = match core::HelperLock::acquire(root) {
        Ok(lock) => lock,
        Err(_) => { core::result(false, "lock-failed", serde_json::json!("Unable to acquire lock")); std::process::exit(core::EXIT_FAIL); }
    };
    core::progress("Checking transaction");
    match apps::execute(root, &core::SystemRunner, &args[1], request, caller.uid) {
        Ok(detail) => { core::result(true, "ok", detail); std::process::exit(core::EXIT_OK); }
        Err(e) => { core::result(false, e.code, serde_json::json!(e.detail)); std::process::exit(if e.code == "invalid-input" || e.code == "protected" || e.code == "replaces-system-package" { core::EXIT_INVALID } else { core::EXIT_FAIL }); }
    }
}
