//! Backend building blocks for the Update Center.
pub mod backend;
#[path = "catalog.rs"] pub mod catalog;
pub mod palette;
pub mod restart;
pub mod sanitize;
pub mod flatpak;
pub mod fake;
mod process;
pub mod helper_shutdown;
#[cfg(any(test, feature = "test-hooks"))]
pub mod dnf5daemon;

pub mod helper_client;
pub mod helper_backend;
pub mod ui;

/// True when this binary may honor `AVALONOS_TEST_HOOKS`.
///
/// Compiled only for unit tests, the non-default `test-hooks` feature, and the
/// debug profile that `cargo test` uses for `CARGO_BIN_EXE`. A release or rpm
/// build does not contain the environment read.
#[cfg(any(test, feature = "test-hooks", avalonos_test_hooks))]
pub fn test_hooks_enabled() -> bool {
    std::env::var("AVALONOS_TEST_HOOKS").as_deref() == Ok("1")
}

#[path = "inventory.rs"]
pub mod inventory;
