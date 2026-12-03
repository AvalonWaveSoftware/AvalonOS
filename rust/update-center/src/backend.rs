use serde::{Deserialize, Serialize};
use std::fmt;

pub const SECURITY: &str = "security";
pub const BUGFIX: &str = "bugfix";
pub const ENHANCEMENT: &str = "enhancement";
pub const NEWPACKAGE: &str = "newpackage";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError { Error(String), AuthorizationDenied(String), Unavailable(String) }
impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { Self::Error(s) | Self::AuthorizationDenied(s) | Self::Unavailable(s) => f.write_str(s) }
    }
}
impl std::error::Error for BackendError {}
pub type Result<T> = std::result::Result<T, BackendError>;
pub type Progress<'a> = dyn FnMut(&str, Option<f64>) + 'a;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory { pub advisory_id: String, pub r#type: String, pub severity: String, pub title: String }
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateItem { pub name: String, pub arch: String, pub installed_evr: String, pub available_evr: String, pub repo_id: String, pub summary: String, pub download_size: u64, pub advisories: Vec<Advisory> }
impl UpdateItem {
    pub fn key(&self) -> String { format!("{}.{}", self.name, self.arch) }
    pub fn is_security(&self) -> bool { self.advisories.iter().any(|a| a.r#type == SECURITY) }
    pub fn severity(&self) -> &str {
        let rank = |s: &str| match s.to_lowercase().as_str() { "critical" => 4, "important" => 3, "moderate" => 2, "low" => 1, _ => 0 };
        let mut best = ""; let mut max = 0;
        for a in &self.advisories { let r = rank(&a.severity); if a.r#type == SECURITY && r > max { max = r; best = &a.severity; } }
        best
    }
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogEntry { pub timestamp: i64, pub author: String, pub text: String }
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInfo { pub name: String, pub arch: String, pub installed_evr: String, pub available_evr: String, pub repo_id: String, pub summary: String, pub description: String, pub url: String, pub license: String, pub download_size: u64, pub install_size: u64, pub changelog: Vec<ChangelogEntry>, pub advisories: Vec<Advisory>, pub changelog_source: String }
impl Default for PackageInfo { fn default() -> Self { Self { name: String::new(), arch: String::new(), installed_evr: String::new(), available_evr: String::new(), repo_id: String::new(), summary: String::new(), description: String::new(), url: String::new(), license: String::new(), download_size: 0, install_size: 0, changelog: vec![], advisories: vec![], changelog_source: "available".into() } } }
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionResult { pub ok: bool, pub message: String, pub upgraded: Vec<String>, pub details: Vec<String> }
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionItem { pub object_type: String, pub action: String, pub name: String, pub evr: String, pub arch: String }
impl TransactionItem { pub fn key(&self) -> String { format!("{}.{}", self.name, self.arch) } }
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionPreview { pub ok: bool, pub items: Vec<TransactionItem>, pub problems: Vec<String>, pub needs_confirm: bool, pub beyond_selection: Vec<String> }
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartStatus { pub reboot_required: bool, pub reasons: Vec<String>, pub error: String }
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakUpdate { pub r#ref: String, pub app_id: String, pub name: String, pub branch: String, pub origin: String, pub installation: String, pub new_version: String }
impl FlatpakUpdate { pub fn key(&self) -> String { format!("{}:{}", self.installation, self.r#ref) } }

pub fn classify_preview(items: &[TransactionItem], selected_keys: &[String], full: bool) -> (bool, Vec<String>) {
    let mut reasons = Vec::new();
    for it in items {
        let package = it.object_type.is_empty() || it.object_type == "Package";
        let nevra = format!("{}-{}.{}", it.name, it.evr, it.arch);
        let action = if it.action.is_empty() { "change" } else { &it.action };
        if !package { if it.action != "Replaced" { reasons.push(format!("{} {} {}", action, it.object_type, if it.name.is_empty() { it.key() } else { it.name.clone() })); } }
        else if it.action == "Replaced" {
            if !items.iter().any(|other| (other.object_type.is_empty() || other.object_type == "Package") && other.name == it.name && other.arch == it.arch && ["Upgrade", "Downgrade", "Reinstall", "Install"].contains(&other.action.as_str())) { reasons.push(format!("obsoleted {nevra}")); }
        } else if ["Remove", "Downgrade", "Obsoleted"].contains(&it.action.as_str()) { reasons.push(format!("{action} {nevra}")); }
        else if it.action == "Upgrade" || it.action == "Install" {
            if full && it.action == "Install" { reasons.push(format!("extra install {nevra}")); }
            else if !full && !selected_keys.contains(&it.key()) { reasons.push(format!("extra {} {nevra}", it.action.to_lowercase())); }
        } else { reasons.push(format!("{action} {nevra}")); }
    }
    (!reasons.is_empty(), reasons)
}
pub trait Backend {
    /// Error from the most recent advisory fetch, or the empty string.
    fn advisory_error(&self) -> &str { "" }
    fn refresh(&mut self, progress: Option<&mut Progress<'_>>) -> Result<()>;
    fn list_updates(&mut self) -> Result<Vec<UpdateItem>>;
    fn package_info(&mut self, key: &str) -> Result<PackageInfo>;
    fn update_packages(&mut self, keys: &[String], progress: Option<&mut Progress<'_>>) -> Result<TransactionResult>;
    fn full_system_update(&mut self, progress: Option<&mut Progress<'_>>) -> Result<TransactionResult>;
    fn preview_update(&mut self, keys: &[String]) -> Result<TransactionPreview>;
    fn preview_full_update(&mut self) -> Result<TransactionPreview>;
    fn commit_preview(&mut self, progress: Option<&mut Progress<'_>>) -> Result<TransactionResult>;
    fn cancel_preview(&mut self);
    fn close(&mut self);
}
pub trait FlatpakBackend {
    fn list_updates(&mut self) -> Result<Vec<FlatpakUpdate>>;
    fn update(&mut self, keys: &[String], progress: Option<&mut Progress<'_>>) -> Result<TransactionResult>;
}

/// Mark an update transaction active or inactive. Call before and after every
/// operation that can mutate system packages, including Flatpak operations.
/// Shutdown and transaction starts are serialized through the same mutex.
pub fn set_transaction_running(running: bool) {
    if let Ok(mut state) = crate::helper_shutdown::transaction_state().lock() {
        *state = running;
    }
}

/// Best-effort shutdown after the RPM session is closed. Never waits over 3 s.
pub fn stop_helper_daemons() {
    crate::helper_shutdown::stop_system_helpers();
}
