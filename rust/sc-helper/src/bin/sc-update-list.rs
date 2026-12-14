use std::io;
use std::path::Path;
use sc_helper::autoupdate::core;
use sc_helper::updatelist;

fn main() {
    let _caller = match core::privileged_entry() {
        Ok(caller) => caller,
        Err(_) => {
            core::result(
                false,
                "unauthorized",
                serde_json::json!("Caller authorization failed"),
            );
            std::process::exit(core::EXIT_FAIL);
        }
    };
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        core::result(
            false,
            "invalid-input",
            serde_json::json!("Expected one verb"),
        );
        std::process::exit(core::EXIT_INVALID);
    }

    let verb = args[1].as_str();
    let outcome = if !updatelist::is_known_verb(verb) {
        updatelist::execute_verb_locked(&core::SystemRunner, Path::new("/"), verb, &[])
    } else {
        match updatelist::read_request_bytes(io::stdin().lock(), updatelist::REQUEST_MAX_BYTES) {
            Ok(bytes) => {
                updatelist::execute_verb_locked(&core::SystemRunner, Path::new("/"), verb, &bytes)
            }
            Err(err) => updatelist::error_to_outcome(err),
        }
    };

    core::result(outcome.ok, outcome.code, outcome.detail);
    std::process::exit(outcome.exit);
}
