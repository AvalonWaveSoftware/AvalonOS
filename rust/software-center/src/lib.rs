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
pub mod dnf5daemon;

pub mod helper_client;
pub mod ui;

#[path = "inventory.rs"]
pub mod inventory;
