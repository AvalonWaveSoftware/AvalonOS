#[path = "../core.rs"] mod core;
#[path = "../fetch.rs"] mod fetch;
#[path = "../flatpak_remote.rs"] mod flatpak_remote;
#[path = "../source.rs"] mod source;
#[path = "../source_add.rs"] mod source_add;
#[path = "../source_manage.rs"] mod source_manage;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && ["repo-edit", "repo-enable", "repo-disable", "repo-remove", "repo-undo"].contains(&args[1].as_str()) {
        let caller = match core::privileged_entry() {
            Ok(caller) => caller,
            Err(_) => { core::result(false, "unauthorized", serde_json::json!({})); std::process::exit(core::EXIT_FAIL); }
        };
        let request = match core::read_request::<source_manage::Request>(65536) {
            Ok(request) => request,
            Err(_) => { core::result(false, "invalid-input", serde_json::json!({})); std::process::exit(core::EXIT_INVALID); }
        };
        let root = std::path::Path::new("/");
        let _lock = match core::HelperLock::acquire(root) {
            Ok(lock) => lock,
            Err(_) => { core::result(false, "lock-failed", serde_json::json!({})); std::process::exit(core::EXIT_FAIL); }
        };
        let result = source_manage::dispatch(root, &core::SystemRunner, &args[1], request, caller.uid);
        let (exit, code) = match result { Ok(()) => (core::EXIT_OK, "ok"), Err(core::CoreError::HistoryFailed) => (core::EXIT_FAIL, "history-failed"), Err(core::CoreError::Invalid(_) | core::CoreError::Json(_)) => (core::EXIT_INVALID, "invalid-input"), Err(_) => (core::EXIT_FAIL, "operation-failed") };
        core::result(exit == core::EXIT_OK, code, serde_json::json!({}));
        std::process::exit(exit);
    }
    if args.len() != 2 || !["remote-remove", "repo-add", "remote-add", "flathub-readd"].contains(&args[1].as_str()) {
        std::process::exit(sc_helper::run(&["repo-list", "repo-add", "repo-edit", "repo-remove", "repo-enable", "repo-disable", "repo-undo", "remote-list", "remote-add", "remote-remove", "flathub-readd"]));
    }
    let caller = match core::privileged_entry() {
        Ok(caller) => caller,
        Err(_) => { core::result(false, "unauthorized", serde_json::json!("Caller authorization failed")); std::process::exit(core::EXIT_FAIL); }
    };
    if args[1] == "repo-add" {
        let request = match core::read_request::<source_add::AddRequest>(65536) {
            Ok(r) => r,
            Err(_) => { core::result(false, "invalid-input", serde_json::json!("Invalid request")); std::process::exit(core::EXIT_INVALID); }
        };
        let _lock = match core::HelperLock::acquire(std::path::Path::new("/")) {
            Ok(lock) => lock,
            Err(_) => { core::result(false, "lock-failed", serde_json::json!("Unable to acquire lock")); std::process::exit(core::EXIT_FAIL); }
        };
        match source_add::add(std::path::Path::new("/"), &core::SystemRunner, request, caller.uid) {
            Ok(()) => { core::result(true, "ok", serde_json::json!({})); std::process::exit(core::EXIT_OK); }
            Err(code) => { core::result(false, code, serde_json::json!({})); std::process::exit(if code == "invalid-input" { core::EXIT_INVALID } else { core::EXIT_FAIL }); }
        }
    }
    if args[1] == "remote-add" || args[1] == "flathub-readd" {
        let root = std::path::Path::new("/");
        let outcome = if args[1] == "remote-add" {
            match core::read_request::<source::AddRequest>(65536) {
                Ok(request) => match core::HelperLock::acquire(root) {
                    Ok(_lock) => source::add_remote(root, &core::SystemRunner, request, caller.uid),
                    Err(_) => Err("lock-failed"),
                },
                Err(_) => Err("invalid-input"),
            }
        } else {
            match core::read_request::<source::FlathubRequest>(65536) {
                Ok(request) => match core::HelperLock::acquire(root) {
                    Ok(_lock) => source::flathub_readd(root, &core::SystemRunner, request, caller.uid),
                    Err(_) => Err("lock-failed"),
                },
                Err(_) => Err("invalid-input"),
            }
        };
        let (exit, code) = match outcome { Ok(()) => (core::EXIT_OK, "ok"), Err("invalid-input") => (core::EXIT_INVALID, "invalid-input"), Err(code) => (core::EXIT_FAIL, code) };
        core::result(exit == core::EXIT_OK, code, serde_json::json!({}));
        std::process::exit(exit);
    }
    let request = match core::read_request::<source::RemoveRequest>(65536) {
        Ok(r) => r,
        Err(_) => { core::result(false, "invalid-input", serde_json::json!("Invalid request")); std::process::exit(core::EXIT_INVALID); }
    };
    let _lock = match core::HelperLock::acquire(std::path::Path::new("/")) {
        Ok(lock) => lock,
        Err(_) => { core::result(false, "lock-failed", serde_json::json!("Unable to acquire lock")); std::process::exit(core::EXIT_FAIL); }
    };
    match source::remove_remote(std::path::Path::new("/"), &core::SystemRunner, request, caller.uid) {
        Ok(()) => { core::result(true, "ok", serde_json::json!({})); std::process::exit(core::EXIT_OK); }
        Err(code) => { core::result(false, code, serde_json::json!("Unable to remove remote")); std::process::exit(core::EXIT_FAIL); }
    }
}
