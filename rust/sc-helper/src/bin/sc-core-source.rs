#[path = "../core.rs"] mod core;
#[path = "../corecore.rs"] mod corecore;

fn main() {
    let caller = match core::privileged_entry() {
        Ok(caller) => caller,
        Err(_) => { core::result(false, "unauthorized", serde_json::json!("Authorization failed")); std::process::exit(core::EXIT_FAIL); }
    };
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 || !matches!(args[1].as_str(), "core-on" | "core-off") {
        core::result(false, "invalid-input", serde_json::json!("Invalid verb")); std::process::exit(core::EXIT_INVALID);
    }
    let bytes = match args[1].as_str() {
        "core-off" => core::read_request::<corecore::Off>(4096).and_then(|r| serde_json::to_vec(&r).map_err(Into::into)),
        _ => core::read_request::<corecore::On>(4096).and_then(|r| serde_json::to_vec(&r).map_err(Into::into)),
    };
    let bytes = match bytes { Ok(bytes) => bytes, Err(_) => { core::result(false, "invalid-input", serde_json::json!("Invalid request")); std::process::exit(core::EXIT_INVALID); } };
    let root = std::path::Path::new("/");
    let _lock = match core::HelperLock::acquire(root) { Ok(lock) => lock, Err(_) => { core::result(false, "lock-failed", serde_json::json!("Lock failed")); std::process::exit(core::EXIT_FAIL); } };
    core::progress("Changing source state");
    match corecore::change(root, &core::SystemRunner, &args[1], &bytes, caller.uid) {
        Ok(()) => { core::result(true, "ok", serde_json::json!({})); }
        Err(core::CoreError::HistoryFailed) => { core::result(false, "history-failed", serde_json::json!("Source changed but history could not be saved")); std::process::exit(core::EXIT_FAIL); }
        Err(core::CoreError::Invalid(_) | core::CoreError::Json(_)) => { core::result(false, "invalid-input", serde_json::json!("Invalid request or configuration")); std::process::exit(core::EXIT_INVALID); }
        Err(_) => { core::result(false, "failed", serde_json::json!("Source change failed; check system state and history")); std::process::exit(core::EXIT_FAIL); }
    }
}
