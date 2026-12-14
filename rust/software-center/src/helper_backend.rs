//! RPM updates through the privileged helper protocol.
use std::collections::BTreeSet;
use serde::Deserialize;
use serde_json::{json, Value};
use crate::backend::{self, Backend, BackendError, Progress, UpdateItem, PackageInfo, TransactionItem, TransactionPreview, TransactionResult, Advisory, ChangelogEntry};
use crate::helper_client::{self, Wrapper, HelperOutcome, ClientError};

type Runner = dyn Fn(Wrapper, &str, &Value) -> Result<HelperOutcome, ClientError> + Send;
pub struct HelperBackend { runner: Box<Runner>, advisory: String, plan: Option<(Vec<String>, String)> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> { #[serde(rename="type")] kind: String, ok: bool, code: String, detail: T }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAdvisory { advisory_id: String, r#type: String, severity: String, title: String }
impl From<WireAdvisory> for Advisory { fn from(a: WireAdvisory) -> Self { Self { advisory_id:a.advisory_id, r#type:a.r#type, severity:a.severity, title:a.title } } }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package { name:String, arch:String, installed_evr:String, available_evr:String, repo:String, action:String, summary:String, download_size:u64, advisories:Vec<WireAdvisory> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List { count:usize, packages:Vec<Package>, advisory_error:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change { timestamp:i64, author:String, text:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Info { name:String, arch:String, installed_evr:String, available_evr:String, repo:String, summary:String, description:String, url:String, license:String, download_size:u64, install_size:u64, changelog:Vec<Change>, advisories:Vec<WireAdvisory>, changelog_source:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item { object_type:String, action:String, name:String, evr:String, arch:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan { keys:Vec<String>, items:Vec<Item>, problems:Vec<String>, plan_id:String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit { updated:u64, failed:u64, upgraded:Vec<String>, message:String }
const ALLOWED_ACTIONS: &[&str] = &[
    "Upgrade",
    "Install",
    "Remove",
    "Downgrade",
    "Reinstall",
    "Obsoleted",
    "Replaced",
];

fn invalid() -> BackendError { BackendError::Error("Invalid helper response".into()) }
fn clean(s: &str, max: usize, multiline: bool) -> bool {
    s.len() <= max
        && !s.chars().any(|c| {
            let allowed_ws = multiline && matches!(c, '\n' | '\t');
            (!allowed_ws && c.is_control())
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}'
                )
        })
}
fn valid_value(v: &Value, field: &str) -> bool {
    match v {
        Value::String(s) => {
            let multiline = field == "description" || field == "text";
            clean(s, if multiline { 4096 } else { 256 }, multiline)
        }
        Value::Array(a) => {
            a.len()
                <= match field {
                    "packages" | "keys" | "upgraded" => 200,
                    "items" => 200,
                    "advisories" | "changelog" | "problems" => 20,
                    _ => 0,
                }
                && a.iter().all(|v| valid_value(v, ""))
        }
        Value::Object(o) => o.iter().all(|(k, v)| valid_value(v, k)),
        _ => true,
    }
}
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && !s.to_ascii_lowercase().ends_with(".rpm")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}
fn valid_arch(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && !s.eq_ignore_ascii_case("rpm")
        && !s.eq_ignore_ascii_case("src")
        && !s.eq_ignore_ascii_case("nosrc")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn split_key(key: &str) -> Option<(&str, &str)> {
    if key.to_ascii_lowercase().ends_with(".rpm") {
        return None;
    }
    let (name, arch) = key.rsplit_once('.')?;
    if valid_name(name) && valid_arch(arch) { Some((name, arch)) } else { None }
}
fn keys_valid(keys: &[String]) -> bool { let mut seen = BTreeSet::new(); keys.len() <= 200 && keys.iter().all(|k| split_key(k).is_some() && seen.insert(k)) }
fn valid_plan_item(item: &Item) -> bool {
    item.object_type == "Package"
        && ALLOWED_ACTIONS.contains(&item.action.as_str())
        && valid_name(&item.name)
        && valid_arch(&item.arch)
        && !item.evr.is_empty()
}
impl HelperBackend {
    pub fn new() -> Self { Self { runner: Box::new(helper_client::call_worker), advisory: String::new(), plan: None } }
    #[cfg(any(test, feature = "test-hooks", avalonos_test_hooks))]
    #[doc(hidden)]
    pub fn with_runner(
        runner: impl Fn(Wrapper, &str, &Value) -> Result<HelperOutcome, ClientError> + Send + 'static,
    ) -> Self {
        Self { runner: Box::new(runner), advisory: String::new(), plan: None }
    }
    fn call<T: for<'de> Deserialize<'de>>(&self, wrapper: Wrapper, verb: &str, request: Value) -> backend::Result<T> {
        let out = (self.runner)(wrapper, verb, &request).map_err(|e| match e {
            ClientError::AuthCancelled | ClientError::AuthFailed => {
                BackendError::AuthorizationDenied(e.to_string())
            }
            other => BackendError::Error(other.to_string()),
        })?;
        let bytes = serde_json::to_vec(&out.result).map_err(|_| invalid())?;
        if bytes.len() > 512 * 1024 || !valid_value(&out.result, "") { return Err(invalid()); }
        if !out.success {
            let e: Envelope<String> = serde_json::from_value(out.result).map_err(|_| invalid())?;
            if e.kind != "result" || e.ok || e.code.is_empty() { return Err(invalid()); }
            let message = if e.detail.is_empty() { e.code.clone() } else { e.detail };
            if e.code == "unauthorized" {
                return Err(BackendError::AuthorizationDenied(message));
            }
            return Err(BackendError::Error(message));
        }
        let e: Envelope<T> = serde_json::from_value(out.result).map_err(|_| invalid())?;
        if e.kind != "result" || !e.ok || e.code != "ok" { return Err(invalid()); }
        Ok(e.detail)
    }
    fn preview(&mut self, keys: Option<&[String]>) -> backend::Result<TransactionPreview> {
        self.plan = None;
        if let Some(k) = keys {
            if k.is_empty() || !keys_valid(k) {
                return Err(BackendError::Error("Invalid selection".into()));
            }
        }
        let request = match keys { Some(k) => json!({"keys": k}), None => json!({"all": true}) };
        let p: Plan = self.call(Wrapper::UpdateAll, "update-selected-plan", request)?;
        if !keys_valid(&p.keys)
            || !p.keys.windows(2).all(|w| w[0] < w[1])
            || p.plan_id.len() != 64
            || !p.plan_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || (p.keys.is_empty() && !p.items.is_empty())
            || !p.items.iter().all(valid_plan_item)
        {
            return Err(invalid());
        }
        if let Some(k) = keys {
            let mut expected = k.to_vec();
            expected.sort();
            if p.keys != expected { return Err(invalid()); }
        }
        let items: Vec<TransactionItem> = p.items.into_iter().map(|i| TransactionItem { object_type: i.object_type, action: i.action, name: i.name, evr: i.evr, arch: i.arch }).collect();
        let (needs_confirm, beyond_selection) = backend::classify_preview(&items, &p.keys, keys.is_none());
        let ok = p.problems.is_empty();
        if ok { self.plan = Some((p.keys, p.plan_id)); }
        Ok(TransactionPreview { ok, items, problems: p.problems, needs_confirm, beyond_selection })
    }
}
impl Default for HelperBackend { fn default() -> Self { Self::new() } }
impl Backend for HelperBackend {
    fn advisory_error(&self) -> &str { &self.advisory }
    fn refresh(&mut self, _: Option<&mut Progress<'_>>) -> backend::Result<()> { self.advisory.clear(); self.plan = None; Ok(()) }
    fn list_updates(&mut self) -> backend::Result<Vec<UpdateItem>> {
        self.advisory.clear();
        self.plan = None;
        let list: List = self.call(Wrapper::UpdateList, "list-updates", json!({}))?;
        if list.count != list.packages.len() { return Err(invalid()); }
        let mut seen = BTreeSet::new();
        let mut items = Vec::new();
        for p in list.packages {
            if !valid_name(&p.name) || !valid_arch(&p.arch) || p.installed_evr.is_empty() || p.available_evr.is_empty() || p.repo.is_empty() || p.action != "upgrade" || !seen.insert((p.name.clone(), p.arch.clone())) {
                return Err(invalid());
            }
            items.push(UpdateItem { name: p.name, arch: p.arch, installed_evr: p.installed_evr, available_evr: p.available_evr, repo_id: p.repo, summary: p.summary, download_size: p.download_size, advisories: p.advisories.into_iter().map(Into::into).collect() });
        }
        self.advisory = list.advisory_error;
        Ok(items)
    }
    fn package_info(&mut self, key: &str) -> backend::Result<PackageInfo> {
        let (name, arch) = split_key(key).ok_or_else(invalid)?;
        let i: Info = self.call(Wrapper::UpdateList, "package-info", json!({"name": name, "arch": arch}))?;
        if i.name != name
            || i.arch != arch
            || i.installed_evr.is_empty()
            || i.available_evr.is_empty()
            || i.repo.is_empty()
            || !["available", "installed"].contains(&i.changelog_source.as_str())
        {
            return Err(invalid());
        }
        Ok(PackageInfo { name: i.name, arch: i.arch, installed_evr: i.installed_evr, available_evr: i.available_evr, repo_id: i.repo, summary: i.summary, description: i.description, url: i.url, license: i.license, download_size: i.download_size, install_size: i.install_size, changelog: i.changelog.into_iter().map(|c| ChangelogEntry { timestamp: c.timestamp, author: c.author, text: c.text }).collect(), advisories: i.advisories.into_iter().map(Into::into).collect(), changelog_source: i.changelog_source })
    }
    fn preview_update(&mut self, keys: &[String]) -> backend::Result<TransactionPreview> { self.preview(Some(keys)) }
    fn preview_full_update(&mut self) -> backend::Result<TransactionPreview> { self.preview(None) }
    fn commit_preview(&mut self, _: Option<&mut Progress<'_>>) -> backend::Result<TransactionResult> {
        let (keys, plan_id) = self.plan.take().ok_or_else(|| BackendError::Error("No pending preview".into()))?;
        let c: Commit = self.call(Wrapper::UpdateAll, "update-selected", json!({"keys": keys, "plan_id": plan_id}))?;
        if c.message.is_empty()
            || !c.upgraded.iter().all(|s| !s.is_empty())
            || (c.failed == 0 && u64::try_from(c.upgraded.len()).ok() != Some(c.updated))
        {
            return Err(invalid());
        }
        Ok(TransactionResult { ok: c.failed == 0, message: c.message, upgraded: c.upgraded, details: vec![] })
    }
    fn update_packages(&mut self,keys:&[String],p:Option<&mut Progress<'_>>)->backend::Result<TransactionResult> { let preview=self.preview_update(keys)?; if !preview.ok { return Err(BackendError::Error(preview.problems.join("; "))); } self.commit_preview(p) }
    fn full_system_update(&mut self,p:Option<&mut Progress<'_>>)->backend::Result<TransactionResult> { let preview=self.preview_full_update()?; if !preview.ok { return Err(BackendError::Error(preview.problems.join("; "))); } self.commit_preview(p) }
    fn cancel_preview(&mut self) { self.plan=None; }
    fn close(&mut self) { self.plan=None; }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    fn response(detail: Value) -> HelperOutcome { HelperOutcome { progress: vec![], success: true, result: json!({"type": "result", "ok": true, "code": "ok", "detail": detail}) } }
    fn list() -> Value { json!({"count": 1, "packages": [{"name": "pkg", "arch": "x86_64", "installed_evr": "1", "available_evr": "2", "repo": "avalonos", "action": "upgrade", "summary": "test", "download_size": 1, "advisories": []}], "advisory_error": ""}) }
    fn sample_info() -> Value {
        json!({
            "name": "pkg",
            "arch": "x86_64",
            "installed_evr": "1",
            "available_evr": "2",
            "repo": "avalonos",
            "summary": "s",
            "description": "d",
            "url": "",
            "license": "",
            "download_size": 1,
            "install_size": 2,
            "changelog": [],
            "advisories": [],
            "changelog_source": "available"
        })
    }
    fn sample_item(action: &str) -> Value {
        json!({"object_type": "Package", "action": action, "name": "pkg", "evr": "2", "arch": "x86_64"})
    }
    fn fake_results(outputs: Vec<Result<HelperOutcome, ClientError>>) -> (HelperBackend, Arc<Mutex<Vec<(String, Value)>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        let queue = Mutex::new(outputs.into_iter());
        let runner = move |_: Wrapper, verb: &str, request: &Value| {
            seen.lock().unwrap().push((verb.into(), request.clone()));
            queue.lock().unwrap().next().unwrap_or(Err(ClientError::NoResponse))
        };
        (HelperBackend::with_runner(runner), calls)
    }
    fn fake(outputs: Vec<HelperOutcome>) -> (HelperBackend, Arc<Mutex<Vec<(String, Value)>>>) {
        fake_results(outputs.into_iter().map(Ok).collect())
    }
    #[test] fn list_success_and_repo_failure() {
        let (mut b, _) = fake(vec![response(list())]);
        assert_eq!(b.list_updates().unwrap()[0].key(), "pkg.x86_64");
        let failure = HelperOutcome { progress: vec![], success: false, result: json!({"type": "result", "ok": false, "code": "repo-failed", "detail": "repository avalonos failed"}) };
        let (mut b, _) = fake(vec![failure]);
        assert!(b.list_updates().unwrap_err().to_string().contains("avalonos"));
    }
    #[test] fn rejects_unknown_fields_and_bounds() {
        let mut extra = list(); extra["packages"][0]["extra"] = json!(1);
        let mut oversized = list(); oversized["packages"][0]["summary"] = json!("a".repeat(257));
        let mut controls = list(); controls["packages"][0]["summary"] = json!("bad\u{202e}");
        let mut many = list(); many["packages"][0]["advisories"] = json!(vec![json!({}); 21]);
        for value in [extra, oversized, controls, many] {
            let (mut b, _) = fake(vec![response(value)]);
            assert!(b.list_updates().is_err());
        }
    }
    #[test] fn plan_bounds_and_too_large_message() {
        let mut plan = json!({"keys": ["pkg.x86_64"], "items": vec![sample_item("Install"); 200], "problems": [], "plan_id": "a".repeat(64)});
        let (mut b, _) = fake(vec![response(plan.clone())]);
        assert!(b.preview_update(&["pkg.x86_64".into()]).is_ok());
        plan["items"].as_array_mut().unwrap().push(sample_item("Install"));
        let (mut b, _) = fake(vec![response(plan)]);
        assert!(b.preview_update(&["pkg.x86_64".into()]).is_err());
        let failure = HelperOutcome { progress: vec![], success: false, result: json!({"type":"result", "ok":false, "code":"too-large", "detail":"Selection needs more than 200 package changes; select fewer packages"}) };
        let (mut b, _) = fake(vec![failure]);
        assert!(matches!(b.preview_update(&["pkg.x86_64".into()]), Err(BackendError::Error(msg)) if msg.contains("select fewer packages")));
    }
    #[test] fn info_and_plan_round_trip_and_cancel() {
        let id = "a".repeat(64);
        let plan = json!({"keys": ["pkg.x86_64"], "items": [sample_item("Upgrade")], "problems": [], "plan_id": id});
        let (mut b, calls) = fake(vec![
            response(sample_info()),
            response(plan.clone()),
            response(json!({"updated": 1, "failed": 0, "upgraded": ["pkg-2.x86_64"], "message": "done"})),
            response(plan),
        ]);
        assert_eq!(b.package_info("pkg.x86_64").unwrap().description, "d");
        assert!(b.preview_update(&["pkg.x86_64".into()]).unwrap().ok);
        assert!(b.commit_preview(None).unwrap().ok);
        assert_eq!(calls.lock().unwrap()[2].1["plan_id"], id);
        b.preview_full_update().unwrap();
        b.cancel_preview();
        assert!(b.commit_preview(None).is_err());
    }
    #[test] fn drift_is_error_and_consumes_plan() {
        let plan = json!({"keys": ["pkg.x86_64"], "items": [sample_item("Upgrade")], "problems": [], "plan_id": "a".repeat(64)});
        let failure = HelperOutcome { progress: vec![], success: false, result: json!({"type": "result", "ok": false, "code": "plan-drift", "detail": "plan changed"}) };
        let (mut b, _) = fake(vec![response(plan.clone()), failure]);
        b.preview_full_update().unwrap();
        assert!(matches!(b.commit_preview(None), Err(BackendError::Error(msg)) if msg.contains("plan changed")));
        assert!(matches!(b.commit_preview(None), Err(BackendError::Error(msg)) if msg.contains("No pending preview")));

        let (mut b, _) = fake_results(vec![Ok(response(plan)), Err(ClientError::PlanDrift)]);
        b.preview_full_update().unwrap();
        assert!(matches!(b.commit_preview(None), Err(BackendError::Error(msg)) if msg.contains("plan changed")));
        assert!(matches!(b.commit_preview(None), Err(BackendError::Error(msg)) if msg.contains("No pending preview")));
    }
    #[test] fn multiline_description_and_changelog_allowed_while_other_controls_rejected() {
        let description = "AvalonOS security package.\n\nHighlights:\n\t- Hardened defaults\n\t- Signed metadata";
        let changelog_text = "- Fix CVE-2026-0001\n\t* tighten validation\n- Rebuild for Fedora 44";
        let mut info = sample_info();
        info["description"] = json!(description);
        info["changelog"] = json!([
            {"timestamp": 1_700_000_000, "author": "Maintainer <m@avalonos.invalid>", "text": changelog_text},
            {"timestamp": 1_699_000_000, "author": "Maintainer <m@avalonos.invalid>", "text": "- Initial release\n- Second line"}
        ]);
        let (mut b, _) = fake(vec![response(info)]);
        let parsed = b.package_info("pkg.x86_64").unwrap();
        assert_eq!(parsed.description, description);
        assert_eq!(parsed.changelog.len(), 2);
        assert_eq!(parsed.changelog[0].text, changelog_text);

        let mut max_ok = sample_info();
        max_ok["description"] = json!("a".repeat(4096));
        max_ok["changelog"] = json!([{"timestamp": 1, "author": "a", "text": "b".repeat(4096)}]);
        let (mut b, _) = fake(vec![response(max_ok)]);
        assert!(b.package_info("pkg.x86_64").is_ok());

        for field in ["description", "changelog_text"] {
            let mut too_long = sample_info();
            if field == "description" {
                too_long["description"] = json!("a".repeat(4097));
            } else {
                too_long["changelog"] = json!([{"timestamp": 1, "author": "a", "text": "b".repeat(4097)}]);
            }
            let (mut b, _) = fake(vec![response(too_long)]);
            assert!(b.package_info("pkg.x86_64").is_err(), "{field} accepted 4097 bytes");
        }

        for bad in [
            "bad\x1b[31mred",
            "bad\0nul",
            "bad\rreturn",
            "bad\x07bell",
            "bad\x0bvtab",
            "bad\x7fdel",
            "bad\u{0085}nel",
            "bad\u{009b}csi",
            "bad\u{061c}alm",
            "bad\u{200e}lrm",
            "bad\u{200f}rlm",
            "bad\u{2028}lsep",
            "bad\u{2029}psep",
            "bad\u{202e}rtl",
            "bad\u{2066}lri",
            "bad\u{2069}pdi",
        ] {
            let mut bad_desc = sample_info();
            bad_desc["description"] = json!(bad);
            let (mut b, _) = fake(vec![response(bad_desc)]);
            assert!(b.package_info("pkg.x86_64").is_err(), "description accepted {bad:?}");

            let mut bad_text = sample_info();
            bad_text["changelog"] = json!([{"timestamp": 1, "author": "a", "text": bad}]);
            let (mut b, _) = fake(vec![response(bad_text)]);
            assert!(b.package_info("pkg.x86_64").is_err(), "changelog text accepted {bad:?}");
        }

        for bad_ws in ["line1\nline2", "col1\tcol2"] {
            let mut bad_summary = sample_info();
            bad_summary["summary"] = json!(bad_ws);
            let (mut b, _) = fake(vec![response(bad_summary)]);
            assert!(b.package_info("pkg.x86_64").is_err(), "summary accepted {bad_ws:?}");

            let mut bad_author = sample_info();
            bad_author["changelog"] = json!([{"timestamp": 1, "author": bad_ws, "text": "ok"}]);
            let (mut b, _) = fake(vec![response(bad_author)]);
            assert!(b.package_info("pkg.x86_64").is_err(), "author accepted {bad_ws:?}");

            let mut bad_list = list();
            bad_list["packages"][0]["summary"] = json!(bad_ws);
            let (mut b, _) = fake(vec![response(bad_list)]);
            assert!(b.list_updates().is_err(), "list summary accepted {bad_ws:?}");
        }
    }
    #[test] fn empty_full_update_plan_stores_and_commits_unchanged() {
        let id = "b".repeat(64);
        let empty_plan = json!({"keys": [], "items": [], "problems": [], "plan_id": id});
        let noop_commit = json!({"updated": 0, "failed": 0, "upgraded": [], "message": "No updates to apply."});
        let (mut b, calls) = fake(vec![
            response(empty_plan.clone()),
            response(noop_commit.clone()),
            response(empty_plan),
            response(noop_commit),
        ]);
        let preview = b.preview_full_update().unwrap();
        assert!(preview.ok);
        assert!(preview.items.is_empty());
        assert!(!preview.needs_confirm);
        let committed = b.commit_preview(None).unwrap();
        assert!(committed.ok);
        assert_eq!(committed.message, "No updates to apply.");
        assert!(committed.upgraded.is_empty());
        {
            let recorded = calls.lock().unwrap();
            assert_eq!(recorded[0], ("update-selected-plan".into(), json!({"all": true})));
            assert_eq!(recorded[1], ("update-selected".into(), json!({"keys": [], "plan_id": id})));
        }
        let full = b.full_system_update(None).unwrap();
        assert!(full.ok);
        assert_eq!(full.message, "No updates to apply.");

        let (mut b, calls) = fake(vec![]);
        assert!(b.preview_update(&[]).is_err());
        let too_many: Vec<String> = (0..201).map(|i| format!("pkg{i}.x86_64")).collect();
        assert!(b.preview_update(&too_many).is_err());
        assert!(calls.lock().unwrap().is_empty());

        let bad_empty_keys = json!({"keys": [], "items": [sample_item("Upgrade")], "problems": [], "plan_id": "c".repeat(64)});
        let (mut b, _) = fake(vec![response(bad_empty_keys)]);
        assert!(b.preview_full_update().is_err());
        assert!(matches!(b.commit_preview(None), Err(BackendError::Error(msg)) if msg.contains("No pending preview")));
    }
    #[test] fn plan_items_keys_and_plan_id_validation() {
        let id = "0123456789abcdef".repeat(4);
        let all_actions: Vec<Value> = ALLOWED_ACTIONS.iter().map(|a| sample_item(a)).collect();
        let valid_plan = json!({"keys": ["pkg.x86_64"], "items": all_actions, "problems": [], "plan_id": id});
        let (mut b, _) = fake(vec![response(valid_plan)]);
        let preview = b.preview_update(&["pkg.x86_64".into()]).unwrap();
        assert!(preview.ok);
        assert_eq!(preview.items.len(), ALLOWED_ACTIONS.len());

        let bad_items = vec![
            json!({"object_type": "Group", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "x86_64"}),
            json!({"object_type": "", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "x86_64"}),
            json!({"object_type": "Package", "action": "Erase", "name": "pkg", "evr": "2", "arch": "x86_64"}),
            json!({"object_type": "Package", "action": "upgrade", "name": "pkg", "evr": "2", "arch": "x86_64"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "", "evr": "2", "arch": "x86_64"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "-pkg", "evr": "2", "arch": "x86_64"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "pkg.rpm", "evr": "2", "arch": "x86_64"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "pkg/evil", "evr": "2", "arch": "x86_64"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": ""}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "x86-64"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "rpm"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "RPM"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "src"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "nosrc"}),
            json!({"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "", "arch": "x86_64"}),
        ];
        for bad_item in bad_items {
            let plan = json!({"keys": ["pkg.x86_64"], "items": [bad_item], "problems": [], "plan_id": id});
            let (mut b, _) = fake(vec![response(plan)]);
            assert!(b.preview_full_update().is_err());
        }

        let unsorted = json!({"keys": ["z.x86_64", "a.x86_64"], "items": [sample_item("Upgrade")], "problems": [], "plan_id": id});
        let (mut b, _) = fake(vec![response(unsorted)]);
        assert!(b.preview_full_update().is_err());

        let mismatched = json!({"keys": ["other.x86_64"], "items": [sample_item("Upgrade")], "problems": [], "plan_id": id});
        let (mut b, _) = fake(vec![response(mismatched)]);
        assert!(b.preview_update(&["pkg.x86_64".into()]).is_err());

        for bad_id in ["A".repeat(64), "a".repeat(63), "a".repeat(65), "g".repeat(64)] {
            let plan = json!({"keys": ["pkg.x86_64"], "items": [sample_item("Upgrade")], "problems": [], "plan_id": bad_id});
            let (mut b, _) = fake(vec![response(plan)]);
            assert!(b.preview_full_update().is_err(), "accepted bad plan_id {bad_id}");
        }
    }
    #[test] fn list_info_commit_validation_and_plan_clearing() {
        for bad_name in ["-pkg", "pkg.rpm", "pkg.RPM", "pkg.Rpm"] {
            assert!(!valid_name(bad_name), "valid_name accepted {bad_name}");
            let mut bad_list = list();
            bad_list["packages"][0]["name"] = json!(bad_name);
            let (mut b, _) = fake(vec![response(bad_list)]);
            assert!(b.list_updates().is_err());
        }
        for bad_key in [
            "-pkg.x86_64",
            "pkg.rpm",
            "pkg.RPM",
            "pkg.rpm.x86_64",
            "pkg.src",
            "pkg.SRC",
            "pkg.nosrc",
            "pkg.NOSRC",
        ] {
            assert!(split_key(bad_key).is_none(), "split_key accepted {bad_key}");
            let (mut b, _) = fake(vec![]);
            assert!(b.package_info(bad_key).is_err());
            assert!(b.preview_update(&[bad_key.into()]).is_err());
        }
        for bad_arch in ["rpm", "RPM", "Rpm", "src", "SRC", "nosrc", "NOSRC"] {
            assert!(!valid_arch(bad_arch), "valid_arch accepted {bad_arch}");
        }

        let mut bad_count = list();
        bad_count["count"] = json!(2);
        let (mut b, _) = fake(vec![response(bad_count)]);
        assert!(b.list_updates().is_err());

        for field in ["installed_evr", "available_evr", "repo"] {
            let mut bad_info = sample_info();
            bad_info[field] = json!("");
            let (mut b, _) = fake(vec![response(bad_info)]);
            assert!(b.package_info("pkg.x86_64").is_err(), "package_info accepted empty {field}");
        }

        let plan = json!({"keys": ["pkg.x86_64"], "items": [sample_item("Upgrade")], "problems": [], "plan_id": "d".repeat(64)});
        for bad_commit in [
            json!({"updated": 1, "failed": 0, "upgraded": ["pkg-2.x86_64"], "message": ""}),
            json!({"updated": 1, "failed": 0, "upgraded": [""], "message": "done"}),
            json!({"updated": 2, "failed": 0, "upgraded": ["pkg-2.x86_64"], "message": "done"}),
            json!({"updated": 0, "failed": 0, "upgraded": ["pkg-2.x86_64"], "message": "done"}),
            json!({"updated": 0, "failed": 1, "upgraded": [""], "message": "failed"}),
        ] {
            let (mut b, _) = fake(vec![response(plan.clone()), response(bad_commit)]);
            b.preview_full_update().unwrap();
            assert!(b.commit_preview(None).is_err());
        }

        let failed_commit = json!({"updated": 0, "failed": 1, "upgraded": [], "message": "Repository failed."});
        let (mut b, _) = fake(vec![response(plan.clone()), response(failed_commit)]);
        b.preview_full_update().unwrap();
        let res = b.commit_preview(None).unwrap();
        assert!(!res.ok);
        assert_eq!(res.message, "Repository failed.");

        let (mut b, calls) = fake(vec![response(plan), response(list())]);
        b.preview_full_update().unwrap();
        b.list_updates().unwrap();
        assert!(matches!(b.commit_preview(None), Err(BackendError::Error(msg)) if msg.contains("No pending preview")));
        assert_eq!(calls.lock().unwrap().len(), 2);
    }
    #[test] fn auth_errors_map_to_authorization_denied_and_other_errors_stay_error() {
        let unauthorized = HelperOutcome {
            progress: vec![],
            success: false,
            result: json!({"type": "result", "ok": false, "code": "unauthorized", "detail": "Not authorized"}),
        };
        let unauthorized_empty = HelperOutcome {
            progress: vec![],
            success: false,
            result: json!({"type": "result", "ok": false, "code": "unauthorized", "detail": ""}),
        };
        let plan = json!({"keys": ["pkg.x86_64"], "items": [sample_item("Upgrade")], "problems": [], "plan_id": "e".repeat(64)});
        let (mut b, _) = fake_results(vec![
            Err(ClientError::AuthCancelled),
            Err(ClientError::AuthFailed),
            Ok(unauthorized),
            Ok(unauthorized_empty),
            Ok(response(plan)),
            Err(ClientError::AuthCancelled),
        ]);
        assert!(matches!(b.list_updates(), Err(BackendError::AuthorizationDenied(m)) if m.contains("cancelled")));
        assert!(matches!(b.package_info("pkg.x86_64"), Err(BackendError::AuthorizationDenied(m)) if m.contains("failed")));
        assert!(matches!(b.preview_update(&["pkg.x86_64".into()]), Err(BackendError::AuthorizationDenied(m)) if m == "Not authorized"));
        assert!(matches!(b.preview_full_update(), Err(BackendError::AuthorizationDenied(m)) if m == "unauthorized"));
        b.preview_full_update().unwrap();
        assert!(matches!(b.commit_preview(None), Err(BackendError::AuthorizationDenied(m)) if m.contains("cancelled")));

        let repo_failed = HelperOutcome {
            progress: vec![],
            success: false,
            result: json!({"type": "result", "ok": false, "code": "repo-failed", "detail": "repository avalonos failed"}),
        };
        let (mut b, _) = fake_results(vec![
            Ok(repo_failed),
            Err(ClientError::Timeout),
            Err(ClientError::Io(std::io::Error::other("broken"))),
            Err(ClientError::ResponseTooLarge),
        ]);
        assert!(matches!(b.list_updates(), Err(BackendError::Error(_))));
        assert!(matches!(b.list_updates(), Err(BackendError::Error(_))));
        assert!(matches!(b.list_updates(), Err(BackendError::Error(_))));
        assert!(matches!(b.list_updates(), Err(BackendError::Error(_))));
    }
}
