#[path = "../core.rs"] mod core;
#[path = "../updateall.rs"] mod updateall;

fn main() {
    let _caller = match core::privileged_entry() {
        Ok(caller) => caller,
        Err(_) => { core::result(false, "unauthorized", serde_json::json!("Caller authorization failed")); std::process::exit(core::EXIT_FAIL); }
    };
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 || args[1] != "list-updates" {
        core::result(false, "invalid-input", serde_json::json!("Expected one verb"));
        std::process::exit(core::EXIT_INVALID);
    }
    if core::read_request::<updateall::ListRequest>(4096).is_err() {
        core::result(false, "invalid-input", serde_json::json!("Invalid request"));
        std::process::exit(core::EXIT_INVALID);
    }
    let _lock = match core::HelperLock::acquire(std::path::Path::new("/")) {
        Ok(lock) => lock,
        Err(_) => { core::result(false, "lock-failed", serde_json::json!("Unable to acquire lock")); std::process::exit(core::EXIT_FAIL); }
    };
    let code = match updateall::list_pending(&core::SystemRunner) {
        Ok(list) => match serde_json::to_value(&list) {
            Ok(detail) => { core::result(true, "ok", detail); core::EXIT_OK }
            Err(_) => { core::result(false, "resolve-failed", serde_json::json!("Unable to resolve updates safely")); core::EXIT_FAIL }
        },
        Err(err) => {
            let (code, detail, exit) = updateall::list_failure(err);
            core::result(false, code, serde_json::json!(detail));
            exit
        }
    };
    std::process::exit(code);
}
