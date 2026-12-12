#[path = "../core.rs"] mod core;
#[path = "../fetch.rs"] mod fetch;
#[path = "../flatpak_remote.rs"] mod flatpak_remote;
#[path = "../source.rs"] mod source;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 || args[1] != "remote-remove" {
        std::process::exit(sc_helper::run(&["repo-list", "repo-add", "repo-edit", "repo-remove", "repo-enable", "repo-disable", "repo-undo", "remote-list", "remote-add", "remote-remove", "flathub-readd"]));
    }
    if core::privileged_entry().is_err() {
        core::result(false, "unauthorized", serde_json::json!("Caller authorization failed"));
        std::process::exit(core::EXIT_FAIL);
    }
    let request = match core::read_request::<source::RemoveRequest>(65536) {
        Ok(r) => r,
        Err(_) => { core::result(false, "invalid-input", serde_json::json!("Invalid request")); std::process::exit(core::EXIT_INVALID); }
    };
    let _lock = match core::HelperLock::acquire(std::path::Path::new("/")) {
        Ok(lock) => lock,
        Err(_) => { core::result(false, "lock-failed", serde_json::json!("Unable to acquire lock")); std::process::exit(core::EXIT_FAIL); }
    };
    match source::remove_remote(&core::SystemRunner, request) {
        Ok(()) => { core::result(true, "ok", serde_json::json!({})); std::process::exit(core::EXIT_OK); }
        Err(code) => { core::result(false, code, serde_json::json!("Unable to remove remote")); std::process::exit(core::EXIT_FAIL); }
    }
}
