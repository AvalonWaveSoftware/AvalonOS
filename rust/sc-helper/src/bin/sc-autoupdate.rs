use sc_helper::autoupdate::{self, core};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "repair-libdnf5-state" {
        if !nix::unistd::geteuid().is_root() { std::process::exit(1); }
        if let Err(error) = sc_helper::sysimage_repair::repair() {
            eprintln!("libdnf5 state repair failed: {error}");
            std::process::exit(1);
        }
        return;
    }
    let verb = args.get(1).map(String::as_str).unwrap_or("unknown");
    let caller = match if nix::unistd::geteuid().is_root() { core::privileged_entry() } else { Err(core::CoreError::Unauthorized) } {
        Ok(caller) => caller,
        Err(_) => { autoupdate::entry_failure(verb, "auth", "unauthorized"); core::result(false, "unauthorized", serde_json::json!({})); std::process::exit(core::EXIT_FAIL); }
    };
    if args.len() != 2 || !["autoupdate-state", "autoupdate-set", "autoupdate-reset"].contains(&args[1].as_str()) {
        autoupdate::entry_failure(verb, "parse-request", "invalid-request"); core::result(false, "invalid-input", serde_json::json!({})); std::process::exit(core::EXIT_INVALID);
    }
    let request: serde_json::Value = match core::read_request(128 * 1024) {
        Ok(value) => value,
        Err(_) => { autoupdate::entry_failure(verb, "parse-request", "invalid-request"); core::result(false, "invalid-input", serde_json::json!({})); std::process::exit(core::EXIT_INVALID); }
    };
    let root = std::path::Path::new("/");
    let _lock = match core::HelperLock::acquire(root) {
        Ok(lock) => lock,
        Err(_) => { autoupdate::entry_failure(verb, "lock", "lock-failed"); core::result(false, "lock-failed", serde_json::json!({})); std::process::exit(core::EXIT_FAIL); }
    };
    let (code, detail) = autoupdate::dispatch(root, &core::SystemRunner, &args[1], request, caller.uid);
    core::result(code == core::EXIT_OK, if code == core::EXIT_OK { "ok" } else if code == core::EXIT_INVALID { "invalid-input" } else if code == core::EXIT_DRIFT { "drift" } else if detail.get("code").and_then(|v| v.as_str()) == Some("history-failed") { "history-failed" } else { "operation-failed" }, detail);
    std::process::exit(code);
}
