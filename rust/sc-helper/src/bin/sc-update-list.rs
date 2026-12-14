use sc_helper::autoupdate::core;
use sc_helper::updatelist::{self, VerbOutcome};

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

    let outcome = match args[1].as_str() {
        "list-updates" => {
            if core::read_request::<updatelist::ListRequest>(updatelist::REQUEST_MAX_BYTES).is_err()
            {
                VerbOutcome::err("invalid-input", "Invalid request", core::EXIT_INVALID)
            } else {
                match core::HelperLock::acquire(std::path::Path::new("/")) {
                    Ok(_lock) => match updatelist::list_pending(&core::SystemRunner) {
                        Ok(list) => VerbOutcome::ok_bounded(&list),
                        Err(err) => updatelist::error_to_outcome(err),
                    },
                    Err(_) => {
                        VerbOutcome::err("lock-failed", "Unable to acquire lock", core::EXIT_FAIL)
                    }
                }
            }
        }
        "package-info" => {
            match core::read_request::<updatelist::PackageInfoRequest>(
                updatelist::REQUEST_MAX_BYTES,
            ) {
                Ok(req) => match updatelist::validate_package_info_request(&req) {
                    Ok(()) => match core::HelperLock::acquire(std::path::Path::new("/")) {
                        Ok(_lock) => match updatelist::package_info(&core::SystemRunner, &req) {
                            Ok(info) => VerbOutcome::ok_bounded(&info),
                            Err(err) => updatelist::error_to_outcome(err),
                        },
                        Err(_) => VerbOutcome::err(
                            "lock-failed",
                            "Unable to acquire lock",
                            core::EXIT_FAIL,
                        ),
                    },
                    Err(err) => updatelist::error_to_outcome(err),
                },
                Err(_) => VerbOutcome::err("invalid-input", "Invalid request", core::EXIT_INVALID),
            }
        }
        _ => VerbOutcome::err(
            "invalid-input",
            "Unknown verb or arguments",
            core::EXIT_INVALID,
        ),
    };

    core::result(outcome.ok, outcome.code, outcome.detail);
    std::process::exit(outcome.exit);
}
