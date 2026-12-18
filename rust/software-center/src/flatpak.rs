use std::{collections::BTreeMap, path::Path, process::Command, time::Duration};
use crate::{backend::{BackendError, FlatpakBackend, FlatpakUpdate, Progress, Result, TransactionResult}, process, sanitize::strip_controls};
pub const FLATPAK: &str = "/usr/bin/flatpak";
pub const COLUMNS: &str = "ref,application,name,branch,origin,version";
pub const INSTALLATIONS: [&str; 2] = ["system", "user"];
fn executable() -> String {
    #[cfg(any(test, feature = "test-hooks", avalonos_test_hooks))]
    if crate::test_hooks_enabled() { if let Ok(v) = std::env::var("AVALONOS_FLATPAK") { if !v.is_empty() { return v; } } }
    FLATPAK.into()
}
fn clean(s: &str) -> String { strip_controls(s).replace(['\n', '\t'], " ") }
#[derive(Default)]
pub struct FlatpakCliBackend;
impl FlatpakCliBackend {
    pub fn new() -> Self { Self }
    fn call(&self, args: &[String], timeout: u64) -> Result<process::Output> {
        let exe = executable();
        if !Path::new(&exe).exists() { return Err(BackendError::Unavailable("Flatpak is not installed.".into())); }
        process::run(Command::new(exe).args(args), Duration::from_secs(timeout)).map_err(|e| BackendError::Error(format!("flatpak failed: {e}")))
    }
}
impl FlatpakBackend for FlatpakCliBackend {
    fn list_updates(&mut self) -> Result<Vec<FlatpakUpdate>> {
        let mut out = Vec::new(); let mut errors = Vec::new();
        for inst in INSTALLATIONS {
            let cp = self.call(&["remote-ls".into(), "--updates".into(), format!("--{inst}"), format!("--columns={COLUMNS}")], 300)?;
            if cp.code != 0 { errors.push(cp.stderr.trim().lines().last().map(str::to_owned).unwrap_or_else(|| format!("rc={}", cp.code))); continue; }
            for line in cp.stdout.lines() {
                let mut f: Vec<&str> = line.split('\t').collect();
                if f.len() < 5 || !f[0].contains('/') { continue; }
                f.resize(6, "");
                let r = f[0].trim(); let raw_app = f[1].trim(); let name = f[2].trim();
                let app = if raw_app.is_empty() { r.split('/').nth(1).unwrap_or("") } else { raw_app };
                out.push(FlatpakUpdate { r#ref: clean(r), app_id: clean(app), name: clean(if name.is_empty() { raw_app } else { name }), branch: clean(f[3].trim()), origin: clean(f[4].trim()), installation: inst.into(), new_version: clean(f[5].trim()) });
            }
        }
        if !errors.is_empty() { return Err(BackendError::Error(format!("flatpak remote-ls failed: {}", errors.join("; ")))); }
        out.sort_by(|a,b| (&a.app_id, &a.installation).cmp(&(&b.app_id, &b.installation))); Ok(out)
    }
    fn update(&mut self, keys: &[String], mut progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> {
        let mut by_inst: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for key in keys {
            let (inst, r) = key.split_once(':').unwrap_or((key, ""));
            if !INSTALLATIONS.contains(&inst) || r.is_empty() || r.starts_with('-') || r.matches('/').count() != 3 { return Err(BackendError::Error(format!("Bad Flatpak key {key:?}"))); }
            by_inst.entry(inst).or_default().push(r);
        }
        if keys.is_empty() { for inst in INSTALLATIONS { by_inst.insert(inst, Vec::new()); } }
        let state = crate::helper_shutdown::transaction_state();
        let mut running = state.lock().map_err(|_| BackendError::Error("Transaction state unavailable".into()))?;
        *running = true;
        let result = (|| {
        let mut done = Vec::new(); let mut failed = Vec::new();
        for inst in INSTALLATIONS {
            let Some(refs) = by_inst.get(inst) else { continue; };
            if let Some(cb) = progress.as_deref_mut() { cb(&format!("Updating {inst} Flatpaks"), None); }
            let mut args = vec!["update".into(), format!("--{inst}"), "--noninteractive".into(), "-y".into()];
            args.extend(refs.iter().map(|s| (*s).to_owned()));
            let cp = self.call(&args, 14400)?;
            if cp.code == 0 { if refs.is_empty() { done.push(format!("all {inst}")); } else { done.extend(refs.iter().map(|s| (*s).to_owned())); } }
            else { let text = if cp.stderr.is_empty() { &cp.stdout } else { &cp.stderr }; let tail = text.trim().lines().last().map(str::to_owned).unwrap_or_else(|| format!("rc={}", cp.code)); failed.push(format!("{inst}: {tail}")); }
        }
        if failed.is_empty() { Ok(TransactionResult { ok: true, message: "Flatpak update finished.".into(), upgraded: done, details: vec![] }) }
        else { Ok(TransactionResult { ok: false, message: format!("Flatpak update failed: {}", failed.join("; ")), upgraded: done, details: failed }) }
        })();
        *running = false;
        result
    }
}
