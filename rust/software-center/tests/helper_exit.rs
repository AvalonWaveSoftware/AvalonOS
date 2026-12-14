//! Exercise early, error, normal-quit and termination-signal cleanup on a private bus.
#[test]
fn exit_paths_stop_only_the_two_helpers() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/helper_exit.py");
    let result = std::process::Command::new("/usr/bin/python3")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_avalonos-software-center"))
        .status()
        .expect("start helper exit test");
    assert!(result.success());
}

#[cfg(feature = "test-hooks")]
#[test]
fn termination_waits_for_transaction_and_session_close_before_stopping_helpers() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/helper_transaction.py");
    let result = std::process::Command::new("/usr/bin/python3")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_avalonos-software-center"))
        .status()
        .expect("start transaction shutdown test");
    assert!(result.success());
}
