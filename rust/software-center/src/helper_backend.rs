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
fn invalid() -> BackendError { BackendError::Error("Invalid helper response".into()) }
fn clean(s:&str, max:usize) -> bool { s.len() <= max && !s.chars().any(|c| c.is_control() || matches!(c, '\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{206f}')) }
fn valid_value(v:&Value, field:&str) -> bool { match v {
    Value::String(s) => clean(s, if field == "description" || field == "text" { 4096 } else { 256 }),
    Value::Array(a) => a.len() <= match field { "packages"|"keys"|"upgraded" => 200, "items" => 1000, "advisories"|"changelog"|"problems" => 20, _ => 0 } && a.iter().all(|v| valid_value(v, "")),
    Value::Object(o) => o.iter().all(|(k,v)| valid_value(v,k)), _ => true,
} }
fn valid_name(s:&str) -> bool { !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)) }
fn valid_arch(s:&str) -> bool { !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') }
fn split_key(key:&str) -> Option<(&str,&str)> { let (name,arch)=key.rsplit_once('.')?; if valid_name(name) && valid_arch(arch) { Some((name,arch)) } else { None } }
fn keys_valid(keys:&[String]) -> bool { let mut seen=BTreeSet::new(); keys.len() <= 200 && keys.iter().all(|k| split_key(k).is_some() && seen.insert(k)) }
impl HelperBackend {
    pub fn new() -> Self { Self { runner:Box::new(helper_client::call_worker), advisory:String::new(), plan:None } }
    fn call<T: for<'de> Deserialize<'de>>(&self, wrapper:Wrapper, verb:&str, request:Value) -> backend::Result<T> {
        let out=(self.runner)(wrapper,verb,&request).map_err(|e| BackendError::Error(e.to_string()))?;
        let bytes=serde_json::to_vec(&out.result).map_err(|_| invalid())?;
        if bytes.len()>512*1024 || !valid_value(&out.result, "") { return Err(invalid()); }
        if !out.success {
            let e:Envelope<String>=serde_json::from_value(out.result).map_err(|_| invalid())?;
            if e.kind!="result" || e.ok || e.code.is_empty() { return Err(invalid()); }
            return Err(BackendError::Error(if e.detail.is_empty() { e.code } else { e.detail }));
        }
        let e:Envelope<T>=serde_json::from_value(out.result).map_err(|_| invalid())?;
        if e.kind!="result" || !e.ok || e.code!="ok" { return Err(invalid()); } Ok(e.detail)
    }
    fn preview(&mut self, keys:Option<&[String]>) -> backend::Result<TransactionPreview> {
        self.plan=None;
        if let Some(k)=keys { if k.is_empty() || !keys_valid(k) { return Err(BackendError::Error("Invalid selection".into())); } }
        let request=match keys { Some(k)=>json!({"keys":k}), None=>json!({"all":true}) };
        let p:Plan=self.call(Wrapper::UpdateAll,"update-selected-plan",request)?;
        if !keys_valid(&p.keys) || !p.keys.windows(2).all(|w| w[0] < w[1]) || p.plan_id.len()!=64 || !p.plan_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Err(invalid()); }
        if let Some(k)=keys { let mut expected=k.to_vec(); expected.sort(); if p.keys!=expected { return Err(invalid()); } }
        let items:Vec<TransactionItem>=p.items.into_iter().map(|i| TransactionItem { object_type:i.object_type, action:i.action, name:i.name, evr:i.evr, arch:i.arch }).collect();
        let (needs_confirm,beyond_selection)=backend::classify_preview(&items,&p.keys,keys.is_none());
        let ok=p.problems.is_empty();
        if ok { self.plan=Some((p.keys,p.plan_id)); }
        Ok(TransactionPreview { ok, items, problems:p.problems, needs_confirm, beyond_selection })
    }
}
impl Default for HelperBackend { fn default()->Self { Self::new() } }
impl Backend for HelperBackend {
    fn advisory_error(&self)->&str { &self.advisory }
    fn refresh(&mut self,_:Option<&mut Progress<'_>>)->backend::Result<()> { self.advisory.clear(); self.plan=None; Ok(()) }
    fn list_updates(&mut self)->backend::Result<Vec<UpdateItem>> {
        self.advisory.clear();
        let list:List=self.call(Wrapper::UpdateList,"list-updates",json!({}))?;
        if list.count!=list.packages.len() { return Err(invalid()); }
        let mut seen=BTreeSet::new(); let mut items=Vec::new();
        for p in list.packages { if !valid_name(&p.name) || !valid_arch(&p.arch) || p.installed_evr.is_empty() || p.available_evr.is_empty() || p.repo.is_empty() || p.action!="upgrade" || !seen.insert((p.name.clone(),p.arch.clone())) { return Err(invalid()); }
            items.push(UpdateItem { name:p.name, arch:p.arch, installed_evr:p.installed_evr, available_evr:p.available_evr, repo_id:p.repo, summary:p.summary, download_size:p.download_size, advisories:p.advisories.into_iter().map(Into::into).collect() }); }
        self.advisory=list.advisory_error; Ok(items)
    }
    fn package_info(&mut self,key:&str)->backend::Result<PackageInfo> {
        let (name,arch)=split_key(key).ok_or_else(invalid)?;
        let i:Info=self.call(Wrapper::UpdateList,"package-info",json!({"name":name,"arch":arch}))?;
        if i.name!=name || i.arch!=arch || !["available","installed"].contains(&i.changelog_source.as_str()) { return Err(invalid()); }
        Ok(PackageInfo { name:i.name,arch:i.arch,installed_evr:i.installed_evr,available_evr:i.available_evr,repo_id:i.repo,summary:i.summary,description:i.description,url:i.url,license:i.license,download_size:i.download_size,install_size:i.install_size,changelog:i.changelog.into_iter().map(|c| ChangelogEntry { timestamp:c.timestamp,author:c.author,text:c.text }).collect(),advisories:i.advisories.into_iter().map(Into::into).collect(),changelog_source:i.changelog_source })
    }
    fn preview_update(&mut self,keys:&[String])->backend::Result<TransactionPreview> { self.preview(Some(keys)) }
    fn preview_full_update(&mut self)->backend::Result<TransactionPreview> { self.preview(None) }
    fn commit_preview(&mut self,_:Option<&mut Progress<'_>>)->backend::Result<TransactionResult> {
        let (keys,plan_id)=self.plan.take().ok_or_else(|| BackendError::Error("No pending preview".into()))?;
        let c:Commit=self.call(Wrapper::UpdateAll,"update-selected",json!({"keys":keys,"plan_id":plan_id}))?;
        let _=c.updated;
        Ok(TransactionResult { ok:c.failed==0, message:c.message, upgraded:c.upgraded, details:vec![] })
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
    fn response(detail:Value)->HelperOutcome { HelperOutcome { progress:vec![], success:true, result:json!({"type":"result","ok":true,"code":"ok","detail":detail}) } }
    fn list()->Value { json!({"count":1,"packages":[{"name":"pkg","arch":"x86_64","installed_evr":"1","available_evr":"2","repo":"avalonos","action":"upgrade","summary":"test","download_size":1,"advisories":[]}],"advisory_error":""}) }
    fn fake(outputs:Vec<HelperOutcome>)->(HelperBackend,Arc<Mutex<Vec<(String,Value)>>>) {
        let calls=Arc::new(Mutex::new(Vec::new())); let seen=calls.clone(); let queue=Mutex::new(outputs.into_iter());
        let runner=move |_:Wrapper,verb:&str,request:&Value| { seen.lock().unwrap().push((verb.into(),request.clone())); queue.lock().unwrap().next().ok_or(ClientError::NoResponse) };
        (HelperBackend { runner:Box::new(runner), advisory:String::new(), plan:None },calls)
    }
    #[test] fn list_success_and_repo_failure() {
        let (mut b,_)=fake(vec![response(list())]); assert_eq!(b.list_updates().unwrap()[0].key(),"pkg.x86_64");
        let failure=HelperOutcome { progress:vec![], success:false, result:json!({"type":"result","ok":false,"code":"repo-failed","detail":"repository avalonos failed"}) };
        let (mut b,_)=fake(vec![failure]); assert!(b.list_updates().unwrap_err().to_string().contains("avalonos"));
    }
    #[test] fn rejects_unknown_fields_and_bounds() {
        let mut extra=list(); extra["packages"][0]["extra"]=json!(1);
        let mut oversized=list(); oversized["packages"][0]["summary"]=json!("a".repeat(257));
        let mut controls=list(); controls["packages"][0]["summary"]=json!("bad\u{202e}");
        let mut many=list(); many["packages"][0]["advisories"]=json!(vec![json!({}); 21]);
        for value in [extra,oversized,controls,many] { let (mut b,_)=fake(vec![response(value)]); assert!(b.list_updates().is_err()); }
    }
    #[test] fn info_and_plan_round_trip_and_cancel() {
        let info=json!({"name":"pkg","arch":"x86_64","installed_evr":"1","available_evr":"2","repo":"avalonos","summary":"s","description":"d","url":"","license":"","download_size":1,"install_size":2,"changelog":[],"advisories":[],"changelog_source":"available"});
        let id="a".repeat(64); let plan=json!({"keys":["pkg.x86_64"],"items":[{"object_type":"Package","action":"Upgrade","name":"pkg","evr":"2","arch":"x86_64"}],"problems":[],"plan_id":id});
        let (mut b,calls)=fake(vec![response(info),response(plan.clone()),response(json!({"updated":1,"failed":0,"upgraded":["pkg-2.x86_64"],"message":"done"})),response(plan)]);
        assert_eq!(b.package_info("pkg.x86_64").unwrap().description,"d");
        assert!(b.preview_update(&["pkg.x86_64".into()]).unwrap().ok);
        assert!(b.commit_preview(None).unwrap().ok);
        assert_eq!(calls.lock().unwrap()[2].1["plan_id"],id);
        b.preview_full_update().unwrap(); b.cancel_preview(); assert!(b.commit_preview(None).is_err());
    }
    #[test] fn drift_is_error_and_consumes_plan() {
        let plan=json!({"keys":["pkg.x86_64"],"items":[],"problems":[],"plan_id":"a".repeat(64)});
        let failure=HelperOutcome { progress:vec![], success:false, result:json!({"type":"result","ok":false,"code":"plan-drift","detail":"plan changed"}) };
        let (mut b,_)=fake(vec![response(plan),failure]); b.preview_full_update().unwrap();
        assert!(b.commit_preview(None).is_err()); assert!(b.commit_preview(None).is_err());
    }
}
