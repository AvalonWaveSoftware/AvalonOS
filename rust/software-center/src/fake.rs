use std::{collections::BTreeMap, thread, time::Duration};
use crate::backend::*;
fn update(name: &str, arch: &str, old: &str, new: &str, repo: &str, summary: &str, size: u64, adv: Option<(&str, &str, &str, &str)>) -> UpdateItem {
    UpdateItem { name: name.into(), arch: arch.into(), installed_evr: old.into(), available_evr: new.into(), repo_id: repo.into(), summary: summary.into(), download_size: size, advisories: adv.into_iter().map(|(id, kind, severity, title)| Advisory { advisory_id: id.into(), r#type: kind.into(), severity: severity.into(), title: title.into() }).collect() }
}
pub fn sample_updates() -> Vec<UpdateItem> { vec![
    update("kernel-core", "x86_64", "6.17.4-300.fc44", "6.17.7-300.fc44", "updates", "The Linux kernel", 18_000_000, Some(("FEDORA-2026-a1b2c3d4e5", SECURITY, "Important", "kernel security update"))),
    update("openssl-libs", "x86_64", "1:3.5.1-1.fc44", "1:3.5.1-3.fc44", "updates", "A general purpose cryptography library", 2_400_000, Some(("FEDORA-2026-f00dfeed01", SECURITY, "Critical", "openssl security update"))),
    update("waybar", "x86_64", "0.12.0-2.fc44", "0.12.0-4.fc44", "updates", "Highly customizable Wayland bar", 900_000, Some(("FEDORA-2026-0badc0de02", BUGFIX, "", "waybar bugfix"))),
    update("python3-textual", "noarch", "4.0.0-4.fc44", "4.0.0-5.fc44", "updates", "TUI framework for Python", 1_100_000, Some(("FEDORA-2026-ab12cd34ef", ENHANCEMENT, "", "textual rebuild"))),
    update("avalonos-desktop-tools", "noarch", "0.1.1-2.fc44", "0.1.2-1.fc44", "avalonos", "AvalonOS desktop helpers", 60_000, None),
] }
pub fn sample_flatpaks() -> Vec<FlatpakUpdate> { vec![FlatpakUpdate { r#ref: "app/md.obsidian.Obsidian/x86_64/stable".into(), app_id: "md.obsidian.Obsidian".into(), name: "Obsidian".into(), branch: "stable".into(), origin: "flathub".into(), installation: "system".into(), new_version: "1.10.2".into() }] }
pub struct FakeBackend {
    updates: BTreeMap<String, UpdateItem>, pub delay: Duration, pub deny_auth: bool, pub fail_with: Option<String>, pub fail_advisories: bool, pub fail_refresh_at: Option<usize>, pub fail_list_at: Option<usize>, pub panic_refresh: bool, pub advisory_error: String, pub preview_items: Option<Vec<TransactionItem>>, pending: Option<TransactionPreview>, pending_keys: Vec<String>, pub calls: Vec<(String, Vec<String>)>, pub closed: bool,
}
impl Default for FakeBackend { fn default() -> Self { Self::new() } }
impl FakeBackend {
    pub fn new() -> Self { Self::with_updates(None) }
    pub fn with_updates(updates: Option<Vec<UpdateItem>>) -> Self { Self { updates: updates.unwrap_or_else(sample_updates).into_iter().map(|u| (u.key(), u)).collect(), delay: Duration::ZERO, deny_auth: false, fail_with: None, fail_advisories: false, fail_refresh_at: None, fail_list_at: None, panic_refresh: false, advisory_error: String::new(), preview_items: None, pending: None, pending_keys: vec![], calls: vec![], closed: false } }
    fn record(&mut self, name: &str, keys: &[String]) { self.calls.push((name.into(), keys.to_vec())); }
    fn sleep(&self) { if !self.delay.is_zero() { thread::sleep(self.delay); } }
    fn transact(&mut self, keys: &[String], mut progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> {
        if self.deny_auth { self.deny_auth = false; return Err(BackendError::AuthorizationDenied("Not authorized: the administrator password was not accepted.".into())); }
        if let Some(message) = self.fail_with.take() { return Ok(TransactionResult { ok: false, message, details: vec!["fake resolver problem".into()], ..Default::default() }); }
        let mut done = Vec::new();
        for (i, key) in keys.iter().enumerate() { if let Some(cb) = progress.as_deref_mut() { cb(&format!("Upgrading {key}"), Some((i+1) as f64 / keys.len().max(1) as f64)); } self.sleep(); if let Some(u) = self.updates.remove(key) { done.push(format!("{}-{}.{}", u.name, u.available_evr, u.arch)); } }
        Ok(TransactionResult { ok: true, message: format!("Upgraded {} package(s).", done.len()), upgraded: done, details: vec![] })
    }
    fn preview_from(&mut self, keys: &[String], full: bool) -> TransactionPreview {
        let items = self.preview_items.clone().unwrap_or_else(|| self.updates.values().filter(|u| full || keys.is_empty() || keys.contains(&u.key())).map(|u| TransactionItem { object_type: "Package".into(), action: "Upgrade".into(), name: u.name.clone(), evr: u.available_evr.clone(), arch: u.arch.clone() }).collect());
        let (needs_confirm, beyond_selection) = classify_preview(&items, keys, full);
        self.pending_keys = if full { items.iter().filter(|it| it.action == "Upgrade").map(TransactionItem::key).collect() } else { keys.to_vec() };
        let p = TransactionPreview { ok: true, items, problems: vec![], needs_confirm, beyond_selection }; self.pending = Some(p.clone()); p
    }
}
impl Backend for FakeBackend {
    fn advisory_error(&self) -> &str { &self.advisory_error }
    fn refresh(&mut self, progress: Option<&mut Progress<'_>>) -> Result<()> { self.record("refresh", &[]); if self.panic_refresh { panic!("fake refresh panic"); } if self.fail_refresh_at == Some(self.calls.iter().filter(|(name, _)| name == "refresh").count()) { return Err(BackendError::Error("fake refresh failure".into())); } if let Some(cb) = progress { cb("Loading repositories", None); } self.sleep(); Ok(()) }
    fn list_updates(&mut self) -> Result<Vec<UpdateItem>> { self.record("list_updates", &[]); if self.fail_list_at == Some(self.calls.iter().filter(|(name, _)| name == "list_updates").count()) { return Err(BackendError::Error("fake list failure".into())); } self.sleep(); self.advisory_error = if self.fail_advisories { "advisory data unavailable".into() } else { String::new() }; let mut v: Vec<_> = self.updates.values().cloned().collect(); v.sort_by(|a,b| (&a.name,&a.arch).cmp(&(&b.name,&b.arch))); if self.fail_advisories { for u in &mut v { u.advisories.clear(); } } Ok(v) }
    fn package_info(&mut self, key: &str) -> Result<PackageInfo> { self.record("package_info", &[key.into()]); self.sleep(); let u = self.updates.get(key).ok_or_else(|| BackendError::Error(format!("No update for {key}")))?; Ok(PackageInfo { name: u.name.clone(), arch: u.arch.clone(), installed_evr: u.installed_evr.clone(), available_evr: u.available_evr.clone(), repo_id: u.repo_id.clone(), summary: u.summary.clone(), description: format!("{}: long description from the fake backend.", u.summary), url: format!("https://example.invalid/{}", u.name), license: "MIT".into(), download_size: u.download_size, install_size: u.download_size * 3, changelog: vec![ChangelogEntry { timestamp: 1764288000, author: format!("Fake Packager <fake@example.invalid> - {}", u.available_evr), text: "- Fix the thing\n- Rebuild".into() }, ChangelogEntry { timestamp: 1761696000, author: format!("Fake Packager <fake@example.invalid> - {}", u.installed_evr), text: "- Initial".into() }], advisories: u.advisories.clone(), changelog_source: "available".into() }) }
    fn update_packages(&mut self, keys: &[String], progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> { self.record("update_packages", keys); let unknown: Vec<_> = keys.iter().filter(|k| !self.updates.contains_key(*k)).cloned().collect(); if !unknown.is_empty() { return Err(BackendError::Error(format!("Not upgradable: {}", unknown.join(", ")))); } self.transact(keys, progress) }
    fn full_system_update(&mut self, progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> { self.record("full_system_update", &[]); let keys: Vec<_> = self.updates.keys().cloned().collect(); self.transact(&keys, progress) }
    fn preview_update(&mut self, keys: &[String]) -> Result<TransactionPreview> { self.record("preview_update", keys); self.sleep(); Ok(self.preview_from(keys, false)) }
    fn preview_full_update(&mut self) -> Result<TransactionPreview> { self.record("preview_full_update", &[]); self.sleep(); Ok(self.preview_from(&[], true)) }
    fn commit_preview(&mut self, progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> { self.record("commit_preview", &[]); let p = self.pending.take().ok_or_else(|| BackendError::Error("No pending preview".into()))?; if !p.ok { return Err(BackendError::Error("Cannot commit a failed preview".into())); } let keys = self.pending_keys.clone(); self.transact(&keys, progress) }
    fn cancel_preview(&mut self) { self.record("cancel_preview", &[]); self.pending = None; }
    fn close(&mut self) { self.closed = true; self.pending = None; }
}
pub struct FakeFlatpakBackend { updates: BTreeMap<String, FlatpakUpdate>, pub calls: Vec<(String, Vec<String>)>, pub fail_with: Option<String> }
impl Default for FakeFlatpakBackend { fn default() -> Self { Self::new() } }
impl FakeFlatpakBackend { pub fn new() -> Self { Self::with_updates(None) } pub fn with_updates(updates: Option<Vec<FlatpakUpdate>>) -> Self { Self { updates: updates.unwrap_or_else(sample_flatpaks).into_iter().map(|u| (u.key(), u)).collect(), calls: vec![], fail_with: None } } }
impl FlatpakBackend for FakeFlatpakBackend {
    fn list_updates(&mut self) -> Result<Vec<FlatpakUpdate>> { self.calls.push(("list_updates".into(), vec![])); let mut v: Vec<_> = self.updates.values().cloned().collect(); v.sort_by(|a,b| a.app_id.cmp(&b.app_id)); Ok(v) }
    fn update(&mut self, keys: &[String], mut progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> { self.calls.push(("update".into(), keys.to_vec())); if let Some(message) = self.fail_with.take() { return Ok(TransactionResult { message, ..Default::default() }); } let keys = if keys.is_empty() { self.updates.keys().cloned().collect() } else { keys.to_vec() }; let mut done = vec![]; for key in keys { if let Some(u) = self.updates.remove(&key) { if let Some(cb) = progress.as_deref_mut() { cb(&format!("Updating {}", u.app_id), None); } done.push(u.r#ref); } } Ok(TransactionResult { ok: true, message: format!("Updated {} Flatpak(s).", done.len()), upgraded: done, details: vec![] }) }
}
#[derive(Default)]
pub struct FakeRestart { pub status: RestartStatus, pub calls: usize }
impl FakeRestart { pub fn check(&mut self) -> RestartStatus { self.calls += 1; self.status.clone() } }
