//! The worker owns the services, serializes daemon calls, and closes the
//! session only after any in-flight call has returned.
use std::{sync::mpsc::{self, Receiver, Sender}, thread::{self, JoinHandle}};
use crate::{backend::{Backend, BackendError, FlatpakBackend, PackageInfo, RestartStatus, TransactionPreview, TransactionResult, UpdateItem, FlatpakUpdate}, fake::{FakeBackend, FakeFlatpakBackend}, helper_backend::HelperBackend, flatpak::FlatpakCliBackend, restart};
use super::{Preview, PreviewItem, Query, Row};

pub enum Command { Load, Info(String), Preview(Vec<String>), FullPreview, Commit, Cancel, Flatpak(Vec<String>), Close }
pub enum Reply {
    Progress(String, Option<f64>), Rpm(Vec<Row>, String), RpmError(String),
    SystemQuery { query: Query, rows: Vec<Row>, advisory: String, status: String },
    Flatpak(Vec<Row>), FlatpakError(String), Restart(RestartStatus),
    Loaded(String), Info(String), Preview(TransactionPreview), Finished(String),
    RpmDone(Vec<Row>, String), FlatpakDone(Vec<Row>),
}
pub struct Worker { pub sender: Sender<Command>, pub receiver: Receiver<Reply>, thread: Option<JoinHandle<()>> }

fn rpm_rows(items: Vec<UpdateItem>) -> Vec<Row> {
    items.into_iter().map(|u| {
        let security = u.is_security();
        let kind = if security { format!("SECURITY {}", u.severity()) } else {
            let mut kinds = Vec::new();
            for a in &u.advisories { if !a.r#type.is_empty() && !kinds.contains(&a.r#type) { kinds.push(a.r#type.clone()); } }
            kinds.join(", ")
        };
        Row { key: u.key(), cells: vec![u.name, u.installed_evr, u.available_evr, u.repo_id, kind], security }
    }).collect()
}
fn system_query(result: Result<(Vec<UpdateItem>, String), String>) -> (Query, Vec<Row>, String, String) {
    match result {
        Ok((items, advisory)) => (Query::Ready, rpm_rows(items), advisory, "Updates loaded.".into()),
        Err(error) => (Query::Unknown, Vec::new(), String::new(), error),
    }
}
fn flatpak_rows(items: Vec<FlatpakUpdate>) -> Vec<Row> {
    items.into_iter().map(|u| Row { key: u.key(), cells: vec![u.name, u.branch, u.origin, u.installation, u.new_version], security: false }).collect()
}
fn failure(result: &TransactionResult) -> String {
    failure_message(&result.message, &result.details)
}
fn failure_message(message: &str, details: &[String]) -> String {
    let details = details.iter().filter(|d| !d.is_empty()).take(3).cloned().collect::<Vec<_>>();
    if details.is_empty() { message.to_owned() } else { format!("{} — {}", message, details.join("; ")) }
}
pub fn display_preview(p: TransactionPreview) -> Preview {
    Preview { items: p.items.into_iter().map(|i| PreviewItem { object_type: i.object_type, action: i.action, name: i.name, evr: i.evr, arch: i.arch }).collect(), needs_confirm: p.needs_confirm, beyond_selection: p.beyond_selection }
}
pub fn info_body(info: PackageInfo) -> String {
    let advisories = info.advisories.iter().map(|a| format!("• {}{} {} {}", if a.r#type == "security" { "SECURITY " } else { "" }, a.advisory_id, a.severity, a.title)).collect::<Vec<_>>();
    let mut changes = info.changelog.clone();
    changes.sort_by(|a,b| b.timestamp.cmp(&a.timestamp));
    let changes = changes.iter().map(|e| format!("{}  {}\n{}", date(e.timestamp), e.author, e.text)).collect::<Vec<_>>();
    let heading = if info.changelog_source == "installed" { format!("Changelog of the INSTALLED version {} (newest first; the update's changelog is not in the downloaded repository metadata)", info.installed_evr) } else { "Changelog (newest first)".to_owned() };
    format!("{}.{}\n{} → {}\nRepository: {}\n\n{}\nLicense: {}\nURL: {}\nDownload size: {} bytes\nInstall size: {} bytes\n\nAdvisories\n{}\n\nDescription\n{}\n\n{}\n{}", info.name, info.arch, info.installed_evr, info.available_evr, info.repo_id, info.summary, if info.license.is_empty() { "Unknown" } else { &info.license }, if info.url.is_empty() { "None" } else { &info.url }, info.download_size, info.install_size, if advisories.is_empty() { "None".into() } else { advisories.join("\n") }, info.description, heading, if changes.is_empty() { "None".into() } else { changes.join("\n\n") })
}
// GNU date uses the same local timezone convention as datetime.fromtimestamp.
fn date(timestamp: i64) -> String {
    if let Ok(out) = std::process::Command::new("/usr/bin/date").args(["-d", &format!("@{}", timestamp), "+%Y-%m-%d"]).env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8").output() {
        if out.status.success() { return String::from_utf8_lossy(&out.stdout).trim().to_owned(); }
    }
    let days = timestamp.div_euclid(86400) + 719468;
    let era = days.div_euclid(146097);
    let doe = days - era * 146097;
    let yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe/4 - yoe/100);
    let mp = (5*doy + 2)/153;
    let d = doy - (153*mp+2)/5+1;
    let m = mp + if mp < 10 {3} else {-9};
    format!("{:04}-{:02}-{:02}", y + if m <= 2 {1} else {0}, m, d)
}
impl Worker {
    pub fn start(demo: bool) -> Result<Self, String> {
        let rpm: Box<dyn Backend + Send> = if demo {
            let mut backend = FakeBackend::new();
            backend.delay = std::time::Duration::from_millis(200);
            Box::new(backend)
        } else {
            #[cfg(feature = "test-hooks")]
            let backend: Box<dyn Backend + Send> = if crate::test_hooks_enabled() {
                Box::new(crate::dnf5daemon::Dnf5DaemonBackend::new().map_err(|e| e.to_string())?)
            } else {
                Box::new(HelperBackend::new())
            };
            #[cfg(not(feature = "test-hooks"))]
            let backend: Box<dyn Backend + Send> = Box::new(HelperBackend::new());
            backend
        };
        let flatpak: Box<dyn FlatpakBackend + Send> = if demo { Box::new(FakeFlatpakBackend::new()) } else { Box::new(FlatpakCliBackend::new()) };
        let (tx, commands) = mpsc::channel();
        let (replies, rx) = mpsc::channel();
        let handle = thread::spawn(move || run(rpm, flatpak, demo, commands, replies));
        Ok(Self { sender: tx, receiver: rx, thread: Some(handle) })
    }
    #[doc(hidden)]
    pub fn with_fake(rpm: FakeBackend, flatpak: FakeFlatpakBackend) -> Self {
        Self::with_flatpak(rpm, Box::new(flatpak))
    }
    #[doc(hidden)]
    pub fn with_flatpak(rpm: FakeBackend, flatpak: Box<dyn FlatpakBackend + Send>) -> Self {
        Self::with_backend(Box::new(rpm), flatpak)
    }
    #[doc(hidden)]
    pub fn with_backend(rpm: Box<dyn Backend + Send>, flatpak: Box<dyn FlatpakBackend + Send>) -> Self {
        let (sender, commands) = mpsc::channel();
        let (replies, receiver) = mpsc::channel();
        let thread = thread::spawn(move || run(rpm, flatpak, true, commands, replies));
        Self { sender, receiver, thread: Some(thread) }
    }
    pub fn close(&mut self) {
        let _ = self.sender.send(Command::Close);
        if let Some(handle) = self.thread.take() { let _ = handle.join(); }
    }
}
impl Drop for Worker { fn drop(&mut self) { self.close(); } }
fn run(rpm: Box<dyn Backend + Send>, flatpak: Box<dyn FlatpakBackend + Send>, demo: bool, commands: Receiver<Command>, replies: Sender<Reply>) {
    let notify: Box<dyn Fn(&RestartStatus) + Send> = if demo {
        Box::new(|_| {})
    } else {
        Box::new(restart::notify_reboot)
    };
    run_with_notifier(rpm, flatpak, demo, commands, replies, notify);
}

fn run_with_notifier(mut rpm: Box<dyn Backend + Send>, mut flatpak: Box<dyn FlatpakBackend + Send>, demo: bool, commands: Receiver<Command>, replies: Sender<Reply>, notify: Box<dyn Fn(&RestartStatus) + Send>) {
    let progress_tx = replies.clone();
    let mut progress = move |message: &str, fraction: Option<f64>| { let _ = progress_tx.send(Reply::Progress(message.to_owned(), fraction)); };
    while let Ok(command) = commands.recv() {
        if matches!(command, Command::Close) { break; }
        let loading = matches!(&command, Command::Load);
        let mut invalidate_flatpak_on_panic = matches!(&command, Command::Load | Command::Flatpak(_));
        let mut restart_sent = false;
        let mut invalidate_rpm_on_panic = matches!(&command, Command::Load | Command::Commit);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match command {
            Command::Close => {},
            Command::Load => {
                let daemon_result = match rpm.refresh(Some(&mut progress)).and_then(|()| rpm.list_updates()) {
                    Ok(items) => { let advisory = Backend::advisory_error(&*rpm).to_owned(); invalidate_rpm_on_panic = false; Ok((items, advisory)) }
                    Err(error) => { invalidate_rpm_on_panic = false; Err(error.to_string()) }
                };
                let (query, rows, advisory, status) = system_query(daemon_result);
                let loaded_query = query;
                let _ = replies.send(Reply::SystemQuery { query, rows, advisory, status });
                let mut flatpak_problem = None;
                match flatpak.list_updates() {
                    Ok(items) => { let _ = replies.send(Reply::Flatpak(flatpak_rows(items))); }
                    Err(e) => { let message = format!("Flatpak: {}", e); let _ = replies.send(Reply::FlatpakError(message.clone())); flatpak_problem = Some(message); }
                }
                invalidate_flatpak_on_panic = false;
                let restart_status = if demo { RestartStatus { reboot_required: true, reasons: vec!["kernel-core".into()], error: String::new() } } else { restart::check_restart() };
                let _ = replies.send(Reply::Restart(restart_status)); restart_sent = true;
                let loaded = if loaded_query == Query::Ready { flatpak_problem.unwrap_or_else(|| "Updates loaded.".into()) } else { "Updates loaded.".into() };
                let _ = replies.send(Reply::Loaded(loaded));
            }
            Command::Info(key) => {
                let body = match rpm.package_info(&key) {
                    Ok(i) => info_body(i),
                    Err(BackendError::AuthorizationDenied(message)) => message,
                    Err(e) => {
                        let message = e.to_string();
                        let _ = replies.send(Reply::RpmError(message.clone()));
                        message
                    }
                };
                let _ = replies.send(Reply::Info(body));
            }
            Command::Preview(keys) => match rpm.preview_update(&keys) {
                Ok(p) => { let _ = replies.send(Reply::Preview(p)); }
                Err(BackendError::AuthorizationDenied(message)) => { let _ = replies.send(Reply::Finished(message)); }
                Err(e) => {
                    let message = e.to_string();
                    let _ = replies.send(Reply::RpmError(message.clone()));
                    let _ = replies.send(Reply::Finished(message));
                }
            },
            Command::FullPreview => match rpm.preview_full_update() {
                Ok(p) => { let _ = replies.send(Reply::Preview(p)); }
                Err(BackendError::AuthorizationDenied(message)) => { let _ = replies.send(Reply::Finished(message)); }
                Err(e) => {
                    let message = e.to_string();
                    let _ = replies.send(Reply::RpmError(message.clone()));
                    let _ = replies.send(Reply::Finished(message));
                }
            },
            Command::Cancel => { rpm.cancel_preview(); let _ = replies.send(Reply::Finished("Transaction cancelled.".into())); }
            Command::Commit => match rpm.commit_preview(Some(&mut progress)) {
                Ok(result) if result.ok => {
                    let mut reload_error = None;
                    let _ = replies.send(Reply::SystemQuery { query: Query::Unknown, rows: Vec::new(), advisory: String::new(), status: "Checking updates...".into() });
                    let daemon_result = rpm.refresh(Some(&mut progress)).and_then(|()| rpm.list_updates())
                        .map(|items| (items, Backend::advisory_error(&*rpm).to_owned())).map_err(|error| error.to_string());
                    let (query, rows, advisory, status) = system_query(daemon_result);
                    if query != Query::Ready { reload_error = Some(status.clone()); }
                    let _ = replies.send(Reply::SystemQuery { query, rows, advisory, status });
                    invalidate_rpm_on_panic = false;
                    let status = if demo { RestartStatus { reboot_required: true, reasons: vec!["kernel-core".into()], error: String::new() } } else { restart::check_restart() };
                    if status.reboot_required || !status.error.is_empty() { notify(&status); }
                    let _ = replies.send(Reply::Restart(status));
                    let _ = replies.send(Reply::Finished(if let Some(error) = reload_error { error } else { result.message.clone() }));
                }
                Ok(result) => {
                    let message = failure(&result);
                    let _ = replies.send(Reply::RpmError(message.clone()));
                    invalidate_rpm_on_panic = false;
                    let _ = replies.send(Reply::Finished(message));
                }
                // Confirmed pre-transaction denial: the commit did not start, so Loaded rows stay valid.
                Err(BackendError::AuthorizationDenied(message)) => { let _ = replies.send(Reply::Finished(message)); }
                Err(error) => {
                    let message = error.to_string();
                    let _ = replies.send(Reply::RpmError(message.clone()));
                    invalidate_rpm_on_panic = false;
                    let _ = replies.send(Reply::Finished(message));
                }
            },
            Command::Flatpak(keys) => match flatpak.update(&keys, Some(&mut progress)) {
                Ok(result) => { if !result.ok { let _ = replies.send(Reply::FlatpakError(failure(&result))); } if result.ok { match flatpak.list_updates() { Ok(items) => { let _ = replies.send(Reply::FlatpakDone(flatpak_rows(items))); }, Err(error) => { let message = error.to_string(); let _ = replies.send(Reply::FlatpakError(message.clone())); let _ = replies.send(Reply::Finished(message)); return; } } } let _ = replies.send(Reply::Finished(if result.ok { result.message.clone() } else { failure(&result) })); },
                Err(e) => { let message = e.to_string(); let _ = replies.send(Reply::FlatpakError(message.clone())); let _ = replies.send(Reply::Finished(message)); }
            },
        }
        }));
        if let Err(payload) = outcome {
            let detail = payload.downcast_ref::<String>().map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("backend worker panicked");
            let message = format!("Unexpected error: {detail}");
            if invalidate_flatpak_on_panic { let _ = replies.send(Reply::FlatpakError(message.clone())); }
            if loading && !restart_sent { let _ = replies.send(Reply::Restart(RestartStatus { error: "Restart check did not complete".into(), ..Default::default() })); }
            if invalidate_rpm_on_panic { let _ = replies.send(Reply::RpmError(message.clone())); }
            let reply = if loading { Reply::Loaded(message) } else { Reply::Finished(message) };
            let _ = replies.send(reply);
        }
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { rpm.close(); }));
    // Drop the backend before stopping helpers; its Drop may also close a session.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(rpm)));
    #[cfg(not(test))]
    crate::backend::stop_helper_daemons();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    fn next(worker: &Worker) -> Reply { worker.receiver.recv_timeout(Duration::from_secs(5)).expect("worker reply") }
    fn load(worker: &Worker) -> (Vec<Row>, Vec<Row>, RestartStatus) {
        worker.sender.send(Command::Load).unwrap();
        let (mut rpm, mut flatpak, mut restart) = (None, None, None);
        loop { match next(worker) {
            Reply::SystemQuery { rows, .. } => rpm = Some(rows), Reply::Flatpak(rows) => flatpak = Some(rows),
            Reply::Restart(status) => restart = Some(status), Reply::Loaded(_) => break, _ => {}
        }}
        (rpm.unwrap(), flatpak.unwrap(), restart.unwrap())
    }
    #[test]
    fn rpm_load_failures_and_panic_send_typed_errors() {
        for mode in 0..3 {
            let mut fake = FakeBackend::new();
            match mode { 0 => fake.fail_refresh_at = Some(1), 1 => fake.fail_list_at = Some(1), _ => fake.panic_refresh = true }
            let mut worker = configured(fake);
            worker.sender.send(Command::Load).unwrap();
            let (mut saw_unknown, mut saw_panic) = (false, false);
            loop { match next(&worker) {
                Reply::SystemQuery { query, rows, .. } => saw_unknown = query == Query::Unknown && rows.is_empty(),
                Reply::RpmError(e) => saw_panic = e.contains("panic"),
                Reply::Loaded(_) => break, _ => {}
            } }
            if mode == 2 { assert!(saw_panic && !saw_unknown); } else { assert!(saw_unknown && !saw_panic); }
            worker.close();
        }
    }
    #[test]
    fn successful_load_then_refresh_failure_is_reported() {
        let mut fake = FakeBackend::new(); fake.fail_refresh_at = Some(2);
        let mut worker = configured(fake); let (rows, _, _) = load(&worker); assert!(!rows.is_empty());
        worker.sender.send(Command::Load).unwrap();
        let mut failed = false;
        loop { match next(&worker) {
            Reply::SystemQuery { query, rows, .. } => failed = query == Query::Unknown && rows.is_empty(),
            Reply::Loaded(_) => break, _ => {}
        } }
        assert!(failed); worker.close();
    }
    #[test]
    fn flatpak_panic_after_rpm_success_does_not_invalidate_rpm() {
        struct PanicFlatpak;
        impl FlatpakBackend for PanicFlatpak {
            fn list_updates(&mut self) -> crate::backend::Result<Vec<FlatpakUpdate>> { panic!("boom"); }
            fn update(&mut self, _: &[String], _: Option<&mut crate::backend::Progress<'_>>) -> crate::backend::Result<TransactionResult> { panic!("flatpak update boom"); }
        }
        let mut worker = Worker::with_flatpak(FakeBackend::new(), Box::new(PanicFlatpak));
        worker.sender.send(Command::Load).unwrap();
        let (mut rpm_count, mut rpm_error) = (None, None);
        let loaded = loop { match next(&worker) {
            Reply::SystemQuery { rows, .. } => rpm_count = Some(rows.len()),
            Reply::RpmError(e) => rpm_error = Some(e),
            Reply::Loaded(m) => break m,
            _ => {}
        } };
        assert_eq!(rpm_count, Some(5));
        assert!(rpm_error.is_none());
        assert!(loaded.contains("Unexpected error: boom"));
        worker.sender.send(Command::Flatpak(vec!["system:app/x/x86_64/stable".into()])).unwrap();
        let finished = loop { match next(&worker) {
            Reply::RpmError(e) => rpm_error = Some(e),
            Reply::Finished(m) => break m,
            _ => {}
        } };
        assert!(rpm_error.is_none());
        assert!(finished.contains("Unexpected error: flatpak update boom"));
        worker.close();
    }
    #[test]
    fn post_commit_notifier_panic_does_not_invalidate_rpm() {
        let (mut worker, _) = super::test_support::start_with_notifier(
            FakeBackend::new(),
            Box::new(|_| panic!("notify boom")),
        );
        let (rows, _, _) = load(&worker);
        worker.sender.send(Command::Preview(vec![rows[0].key.clone()])).unwrap();
        loop { if let Reply::Preview(_) = next(&worker) { break; } }
        worker.sender.send(Command::Commit).unwrap();
        let (mut rpm_done, mut rpm_error) = (None, None);
        let finished = loop { match next(&worker) {
            Reply::SystemQuery { query: Query::Ready, rows, .. } => rpm_done = Some(rows.len()),
            Reply::RpmError(e) => rpm_error = Some(e),
            Reply::Finished(m) => break m,
            _ => {}
        } };
        assert_eq!(rpm_done, Some(4));
        assert!(rpm_error.is_none());
        assert!(finished.contains("Unexpected error: notify boom"));
        worker.close();
    }
    #[test]
    fn post_commit_list_failure_is_reported() {
        let mut fake = FakeBackend::new(); fake.fail_list_at = Some(2);
        let notified = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = notified.clone();
        let (mut worker, _) = super::test_support::start_with_notifier(fake, Box::new(move |_| { seen.store(true, std::sync::atomic::Ordering::SeqCst); }));
        let (rows, _, _) = load(&worker);
        worker.sender.send(Command::Preview(vec![rows[0].key.clone()])).unwrap();
        loop { if let Reply::Preview(_) = next(&worker) { break; } }
        worker.sender.send(Command::Commit).unwrap();
        let (mut failed, mut restarted) = (false, false);
        loop { match next(&worker) { Reply::SystemQuery { query: Query::Unknown, status, .. } if status != "Checking updates..." => failed = true, Reply::Restart(status) => restarted = status.reboot_required, Reply::Finished(_) => break, _ => {} } }
        assert!(failed && restarted && notified.load(std::sync::atomic::Ordering::SeqCst)); worker.close();
    }
    #[test]
    fn failure_details_are_limited_and_ignore_empty_entries() {
        assert_eq!(failure_message("resolver failed", &["".into(), "first".into(), "second".into(), "third".into(), "fourth".into()]), "resolver failed — first; second; third");
        assert_eq!(failure_message("Not authorized", &[]), "Not authorized");
    }
    fn configured(fake: FakeBackend) -> Worker {
        let (sender, commands) = mpsc::channel();
        let (replies, receiver) = mpsc::channel();
        let thread = thread::spawn(move || run(Box::new(fake), Box::new(FakeFlatpakBackend::new()), true, commands, replies));
        Worker { sender, receiver, thread: Some(thread) }
    }
    fn preview_and_commit(worker: &Worker, key: String) -> (String, bool) {
        worker.sender.send(Command::Preview(vec![key])).unwrap();
        loop { if let Reply::Preview(preview) = next(worker) { assert!(preview.ok); break; } }
        worker.sender.send(Command::Commit).unwrap();
        let mut saw_rpm_error = false;
        loop { match next(worker) { Reply::RpmError(_) => saw_rpm_error = true, Reply::Finished(message) => return (message, saw_rpm_error), _ => {} } }
    }
    #[test]
    fn authorization_denial_and_failed_result_are_reported() {
        let mut fake = FakeBackend::new();
        fake.deny_auth = true;
        let mut worker = configured(fake);
        let (rows, _, _) = load(&worker);
        let (message, saw_rpm_error) = preview_and_commit(&worker, rows[0].key.clone());
        assert!(message.contains("Not authorized"));
        assert!(!saw_rpm_error);
        worker.close();
        let mut fake = FakeBackend::new();
        fake.fail_with = Some("resolver failed".into());
        let mut worker = configured(fake);
        let (rows, _, _) = load(&worker);
        let (message, saw_rpm_error) = preview_and_commit(&worker, rows[0].key.clone());
        assert!(message.contains("resolver failed"));
        assert!(message.contains("fake resolver problem"));
        assert!(saw_rpm_error);
        worker.close();
    }
    #[test]
    fn commit_without_preview_marks_rpm_unknown() {
        let mut worker = configured(FakeBackend::new());
        let _ = load(&worker);
        worker.sender.send(Command::Commit).unwrap();
        let mut saw_rpm_error = false;
        let finished = loop { match next(&worker) {
            Reply::RpmError(message) => { assert!(message.contains("No pending preview")); saw_rpm_error = true; }
            Reply::Finished(message) => break message,
            _ => {}
        } };
        assert!(saw_rpm_error);
        assert!(finished.contains("No pending preview"));
        worker.close();
    }
    #[test]
    fn advisory_failure_keeps_rows_and_reports_unavailability() {
        let mut fake = FakeBackend::new();
        fake.fail_advisories = true;
        let mut worker = configured(fake);
        worker.sender.send(Command::Load).unwrap();
        let (mut count, mut advisory, mut query) = (0, String::new(), Query::Unknown);
        let status = loop { match next(&worker) {
            Reply::SystemQuery { rows, advisory: error, query: q, .. } => { count = rows.len(); advisory = error; query = q; },
            Reply::Loaded(message) => break message, _ => {}
        } };
        assert_eq!(count, 5);
        assert_eq!(query, Query::Ready);
        assert!(advisory.contains("advisory data unavailable"));
        assert_eq!(status, "Updates loaded.");
        worker.close();
    }
    #[test]
    fn demo_load_selected_preview_cancel_then_commit() {
        let mut worker = Worker::start(true).unwrap();
        let (rows, flatpaks, restart) = load(&worker);
        assert_eq!(rows.len(), 5);
        assert_eq!(rows.iter().filter(|r| r.security).count(), 2);
        assert!(rows.iter().filter(|r| r.security).all(|r| r.cells.last().unwrap().contains("SECURITY")));
        assert_eq!(flatpaks.len(), 1);
        assert!(flatpaks[0].cells.iter().any(|s| s == "Obsidian"));
        assert!(restart.reboot_required);
        let keys: Vec<_> = rows.iter().filter(|r| r.security).map(|r| r.key.clone()).collect();
        worker.sender.send(Command::Preview(keys.clone())).unwrap();
        loop { if let Reply::Preview(p) = next(&worker) { assert!(p.ok); assert_eq!(p.items.len(), 2); break; } }
        worker.sender.send(Command::Cancel).unwrap();
        loop { if let Reply::Finished(message) = next(&worker) { assert_eq!(message, "Transaction cancelled."); break; } }
        worker.sender.send(Command::Preview(keys)).unwrap();
        loop { if let Reply::Preview(p) = next(&worker) { assert!(p.ok); break; } }
        worker.sender.send(Command::Commit).unwrap();
        let mut remaining = None;
        loop { match next(&worker) { Reply::SystemQuery { query: Query::Ready, rows, .. } => remaining = Some(rows), Reply::Finished(message) => { assert!(message.contains("Upgraded 2")); break; }, _ => {} } }
        assert_eq!(remaining.unwrap().len(), 3);
        worker.close();
    }
    #[test]
    fn demo_info_full_preview_and_flatpak() {
        let mut worker = Worker::start(true).unwrap();
        let (rows, flatpaks, _) = load(&worker);
        worker.sender.send(Command::Info(rows[0].key.clone())).unwrap();
        loop { if let Reply::Info(body) = next(&worker) { assert!(body.contains("Fix the thing")); break; } }
        worker.sender.send(Command::FullPreview).unwrap();
        loop { if let Reply::Preview(p) = next(&worker) { assert!(p.ok); break; } }
        worker.sender.send(Command::Cancel).unwrap();
        loop { if let Reply::Finished(_) = next(&worker) { break; } }
        worker.sender.send(Command::Flatpak(vec![flatpaks[0].key.clone()])).unwrap();
        let mut remaining = None;
        loop { match next(&worker) { Reply::FlatpakDone(rows) => remaining = Some(rows), Reply::Finished(message) => { assert!(message.contains("Updated 1 Flatpak")); break; }, _ => {} } }
        assert!(remaining.unwrap().is_empty());
        worker.close();
    }
    #[test]
    fn helper_auth_denied_keeps_rows_without_rpm_error_across_commands() {
        use std::sync::Mutex;
        use serde_json::json;
        use crate::helper_client::{ClientError, HelperOutcome, Wrapper};

        let ok = |detail| Ok(HelperOutcome { progress: vec![], success: true, result: json!({"type": "result", "ok": true, "code": "ok", "detail": detail}) });
        let list = json!({"count": 1, "packages": [{"name": "pkg", "arch": "x86_64", "installed_evr": "1", "available_evr": "2", "repo": "avalonos", "action": "upgrade", "summary": "test", "download_size": 1, "advisories": []}], "advisory_error": ""});
        let plan = json!({"keys": ["pkg.x86_64"], "items": [{"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "x86_64"}], "problems": [], "plan_id": "a".repeat(64)});
        let unauthorized = Ok(HelperOutcome { progress: vec![], success: false, result: json!({"type": "result", "ok": false, "code": "unauthorized", "detail": "Not authorized"}) });

        let queue = Mutex::new(vec![
            ok(list),
            Err(ClientError::AuthCancelled),
            Err(ClientError::AuthCancelled),
            Err(ClientError::AuthFailed),
            ok(plan),
            unauthorized,
        ].into_iter());
        let backend = HelperBackend::with_runner(move |_: Wrapper, _: &str, _: &serde_json::Value| {
            queue.lock().unwrap().next().unwrap_or(Err(ClientError::NoResponse))
        });
        let mut worker = Worker::with_backend(Box::new(backend), Box::new(FakeFlatpakBackend::new()));
        let (rows, _, _) = load(&worker);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "pkg.x86_64");

        worker.sender.send(Command::Info("pkg.x86_64".into())).unwrap();
        let mut saw_rpm_error = false;
        let info_body = loop {
            match next(&worker) {
                Reply::RpmError(_) => saw_rpm_error = true,
                Reply::Info(body) => break body,
                _ => {}
            }
        };
        assert!(!saw_rpm_error);
        assert!(info_body.contains("Authentication was cancelled."));

        worker.sender.send(Command::Preview(vec!["pkg.x86_64".into()])).unwrap();
        let mut saw_rpm_error = false;
        let finished = loop {
            match next(&worker) {
                Reply::RpmError(_) => saw_rpm_error = true,
                Reply::Finished(msg) => break msg,
                _ => {}
            }
        };
        assert!(!saw_rpm_error);
        assert!(finished.contains("Authentication was cancelled."));

        worker.sender.send(Command::FullPreview).unwrap();
        let mut saw_rpm_error = false;
        let finished = loop {
            match next(&worker) {
                Reply::RpmError(_) => saw_rpm_error = true,
                Reply::Finished(msg) => break msg,
                _ => {}
            }
        };
        assert!(!saw_rpm_error);
        assert!(finished.contains("Authentication failed."));

        worker.sender.send(Command::Preview(vec!["pkg.x86_64".into()])).unwrap();
        loop { if let Reply::Preview(p) = next(&worker) { assert!(p.ok); break; } }
        worker.sender.send(Command::Commit).unwrap();
        let mut saw_rpm_error = false;
        let finished = loop {
            match next(&worker) {
                Reply::RpmError(_) => saw_rpm_error = true,
                Reply::Finished(msg) => break msg,
                _ => {}
            }
        };
        assert!(!saw_rpm_error);
        assert!(finished.contains("Not authorized"));
        worker.close();
    }
    #[test]
    fn helper_non_auth_errors_still_emit_rpm_error() {
        use std::sync::Mutex;
        use serde_json::json;
        use crate::helper_client::{ClientError, HelperOutcome, Wrapper};

        let ok = |detail| Ok(HelperOutcome { progress: vec![], success: true, result: json!({"type": "result", "ok": true, "code": "ok", "detail": detail}) });
        let list = json!({"count": 1, "packages": [{"name": "pkg", "arch": "x86_64", "installed_evr": "1", "available_evr": "2", "repo": "avalonos", "action": "upgrade", "summary": "test", "download_size": 1, "advisories": []}], "advisory_error": ""});
        let plan = json!({"keys": ["pkg.x86_64"], "items": [{"object_type": "Package", "action": "Upgrade", "name": "pkg", "evr": "2", "arch": "x86_64"}], "problems": [], "plan_id": "a".repeat(64)});
        let repo_failed = Ok(HelperOutcome { progress: vec![], success: false, result: json!({"type": "result", "ok": false, "code": "repo-failed", "detail": "repository avalonos failed"}) });

        let queue = Mutex::new(vec![
            ok(list),
            repo_failed,
            Err(ClientError::Timeout),
            ok(plan),
            Err(ClientError::PlanDrift),
        ].into_iter());
        let backend = HelperBackend::with_runner(move |_: Wrapper, _: &str, _: &serde_json::Value| {
            queue.lock().unwrap().next().unwrap_or(Err(ClientError::NoResponse))
        });
        let mut worker = Worker::with_backend(Box::new(backend), Box::new(FakeFlatpakBackend::new()));
        let _ = load(&worker);

        worker.sender.send(Command::Info("pkg.x86_64".into())).unwrap();
        let mut saw_rpm_error = false;
        loop {
            match next(&worker) {
                Reply::RpmError(m) => { assert!(m.contains("avalonos")); saw_rpm_error = true; }
                Reply::Info(_) => break,
                _ => {}
            }
        }
        assert!(saw_rpm_error);

        worker.sender.send(Command::Preview(vec!["pkg.x86_64".into()])).unwrap();
        let mut saw_rpm_error = false;
        loop {
            match next(&worker) {
                Reply::RpmError(_) => saw_rpm_error = true,
                Reply::Finished(_) => break,
                _ => {}
            }
        }
        assert!(saw_rpm_error);

        worker.sender.send(Command::Preview(vec!["pkg.x86_64".into()])).unwrap();
        loop { if let Reply::Preview(p) = next(&worker) { assert!(p.ok); break; } }
        worker.sender.send(Command::Commit).unwrap();
        let mut saw_rpm_error = false;
        loop {
            match next(&worker) {
                Reply::RpmError(m) => { assert!(m.contains("plan changed")); saw_rpm_error = true; }
                Reply::Finished(_) => break,
                _ => {}
            }
        }
        assert!(saw_rpm_error);
        worker.close();
    }

}

#[doc(hidden)]
pub mod test_support {
    //! Recording adapter for asserting worker calls and thread ownership.
    use super::*;
    use std::sync::{Arc, Mutex};
    use crate::backend::{Progress, Result};

    #[derive(Default)]
    pub struct Trace {
        pub calls: Vec<(String, Vec<String>, std::thread::ThreadId)>,
        pub closed: bool,
    }
    struct RecordingBackend {
        inner: FakeBackend,
        trace: Arc<Mutex<Trace>>,
    }
    impl RecordingBackend {
        fn record(&self, name: &str, keys: &[String]) {
            self.trace.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).calls.push((name.into(), keys.to_vec(), thread::current().id()));
        }
    }
    impl Backend for RecordingBackend {
        fn advisory_error(&self) -> &str { Backend::advisory_error(&self.inner) }
        fn refresh(&mut self, p: Option<&mut Progress<'_>>) -> Result<()> { self.record("refresh", &[]); self.inner.refresh(p) }
        fn list_updates(&mut self) -> Result<Vec<UpdateItem>> { self.record("list_updates", &[]); self.inner.list_updates() }
        fn package_info(&mut self, key: &str) -> Result<PackageInfo> { self.record("package_info", &[key.into()]); self.inner.package_info(key) }
        fn update_packages(&mut self, keys: &[String], p: Option<&mut Progress<'_>>) -> Result<TransactionResult> { self.record("update_packages", keys); self.inner.update_packages(keys, p) }
        fn full_system_update(&mut self, p: Option<&mut Progress<'_>>) -> Result<TransactionResult> { self.record("full_system_update", &[]); self.inner.full_system_update(p) }
        fn preview_update(&mut self, keys: &[String]) -> Result<TransactionPreview> { self.record("preview_update", keys); self.inner.preview_update(keys) }
        fn preview_full_update(&mut self) -> Result<TransactionPreview> { self.record("preview_full_update", &[]); self.inner.preview_full_update() }
        fn commit_preview(&mut self, p: Option<&mut Progress<'_>>) -> Result<TransactionResult> { self.record("commit_preview", &[]); self.inner.commit_preview(p) }
        fn cancel_preview(&mut self) { self.record("cancel_preview", &[]); self.inner.cancel_preview(); }
        fn close(&mut self) { self.record("close", &[]); self.inner.close(); self.trace.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).closed = true; }
    }
    struct RecordingFlatpak {
        inner: FakeFlatpakBackend,
        trace: Arc<Mutex<Trace>>,
    }
    impl FlatpakBackend for RecordingFlatpak {
        fn list_updates(&mut self) -> Result<Vec<FlatpakUpdate>> {
            self.trace.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).calls.push(("flatpak_list_updates".into(), vec![], thread::current().id()));
            self.inner.list_updates()
        }
        fn update(&mut self, keys: &[String], progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> {
            self.trace.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).calls.push(("flatpak_update".into(), keys.to_vec(), thread::current().id()));
            self.inner.update(keys, progress)
        }
    }
    pub fn start(fake: FakeBackend) -> (Worker, Arc<Mutex<Trace>>) {
        start_with_notifier(fake, Box::new(|_| {}))
    }
    pub fn start_with_notifier(fake: FakeBackend, notify: Box<dyn Fn(&RestartStatus) + Send>) -> (Worker, Arc<Mutex<Trace>>) {
        let trace = Arc::new(Mutex::new(Trace::default()));
        let rpm = RecordingBackend { inner: fake, trace: Arc::clone(&trace) };
        let flatpak = RecordingFlatpak { inner: FakeFlatpakBackend::new(), trace: Arc::clone(&trace) };
        let (sender, commands) = mpsc::channel();
        let (replies, receiver) = mpsc::channel();
        let thread = thread::spawn(move || run_with_notifier(Box::new(rpm), Box::new(flatpak), true, commands, replies, notify));
        (Worker { sender, receiver, thread: Some(thread) }, trace)
    }
}
