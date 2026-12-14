//! D-Bus protocol constants, option construction and validation.
use std::collections::HashMap;
use zvariant::{OwnedValue, Value};
use crate::{backend::{BackendError, Result}, sanitize::strip_controls};
pub const SERVICE: &str = "org.rpm.dnf.v0";
pub const MANAGER_PATH: &str = "/org/rpm/dnf/v0";
pub const IFACE_MANAGER: &str = "org.rpm.dnf.v0.SessionManager";
pub const IFACE_BASE: &str = "org.rpm.dnf.v0.Base";
pub const IFACE_RPM: &str = "org.rpm.dnf.v0.rpm.Rpm";
pub const IFACE_GOAL: &str = "org.rpm.dnf.v0.Goal";
pub const IFACE_ADVISORY: &str = "org.rpm.dnf.v0.Advisory";
pub const IFACE_REPO: &str = "org.rpm.dnf.v0.rpm.Repo";
pub const COMMENT: &str = "AvalonOS Update Center";
pub const TIMEOUT_MS: u64 = 4 * 60 * 60 * 1000;
pub const SHORT_TIMEOUT_MS: u64 = 10 * 60 * 1000;
pub const LIST_ATTRS: [&str; 6] = ["name", "arch", "evr", "repo_id", "summary", "download_size"];
pub const INFO_ATTRS: [&str; 11] = ["name", "arch", "evr", "repo_id", "summary", "download_size", "description", "url", "license", "install_size", "changelogs"];
pub const ADVISORY_ATTRS: [&str; 5] = ["name", "type", "severity", "title", "collections"];
pub const REQUIRED_REPO_ID: &str = "avalonos";
const REQUIRED_REPO_DOWNLOAD_ID: &str = "repo:avalonos";
pub const REPO_ATTRS: [&str; 4] = ["id", "enabled", "cache_updated", "pkgs"];
const MAX_REPO_ROWS: usize = 64;
const MAX_DBUS_FIELD_LEN: usize = 512;
const DOWNLOAD_STATUS_SUCCESSFUL: u32 = 0;
const DOWNLOAD_STATUS_ALREADYEXISTS: u32 = 1;
pub const ALLOWED_OPTION_KEYS: [&str; 21] = ["load_system_repo", "load_available_repos", "locale", "package_attrs", "scope", "patterns", "latest-limit", "with_nevra", "with_provides", "with_filenames", "with_binaries", "with_src", "icase", "advisory_attrs", "availability", "contains_pkgs", "enable_disable", "repo_attrs", "interactive", "allow_erasing", "comment"];
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptionValue { Bool(bool), Int(i32), String(String), Strings(Vec<String>) }
pub fn opts(values: impl IntoIterator<Item = (String, OptionValue)>) -> Result<HashMap<String, OwnedValue>> {
    let mut out = HashMap::new();
    for (key, v) in values {
        let key = if key == "latest_limit" { "latest-limit".to_string() } else { key };
        if !ALLOWED_OPTION_KEYS.contains(&key.as_str()) { return Err(BackendError::Error(format!("option {key:?} is not allowed"))); }
        let value = match v { OptionValue::Bool(v) => OwnedValue::from(v), OptionValue::Int(v) => OwnedValue::from(v), OptionValue::String(v) => OwnedValue::try_from(Value::from(v)).map_err(|e| BackendError::Error(e.to_string()))?, OptionValue::Strings(v) => OwnedValue::try_from(Value::from(v)).map_err(|e| BackendError::Error(e.to_string()))? };
        out.insert(key, value);
    }
    Ok(out)
}
pub fn map_error(message: &str) -> BackendError {
    let text = strip_controls(message); let low = text.to_lowercase();
    if ["not authorized", "notauthorized", "accessdenied", "access denied", "authentication", "polkit", "authorization"].iter().any(|s| low.contains(s)) { BackendError::AuthorizationDenied(format!("Not authorized: {text}")) }
    else if ["serviceunknown", "name has no owner", "was not provided by any .service"].iter().any(|s| low.contains(s)) { BackendError::Unavailable(format!("dnf5daemon-server is not available: {text}")) }
    else { BackendError::Error(text) }
}
pub fn validate_keys(keys: &[String]) -> Result<Vec<String>> {
    let mut keys: Vec<String> = keys.iter().filter(|k| !k.is_empty()).cloned().collect();
    for key in &keys { if key.contains(['/', '*', '?']) || key.starts_with('-') || !key.contains('.') { return Err(BackendError::Error(format!("Bad package key {key:?}"))); } }
    keys.sort(); Ok(keys)
}

use std::time::Duration;
use zbus::blocking::{connection::Builder, Connection, Proxy};
use zvariant::OwnedObjectPath;
use crate::backend::{self, Advisory, Backend, ChangelogEntry, PackageInfo, Progress, TransactionItem, TransactionPreview, TransactionResult, UpdateItem};

type Row = HashMap<String, OwnedValue>;
type Options = HashMap<String, OwnedValue>;
type RawTransaction = (String, String, String, Row, Row);

enum DaemonEvent { Progress(String, Option<f64>), Refused(String), RepoFailed(String) }
struct Listener {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: std::thread::JoinHandle<()>,
    path: OwnedObjectPath,
}

fn options(values: &[(&str, OptionValue)]) -> Result<Options> {
    opts(values.iter().map(|(k, v)| ((*k).to_string(), v.clone())))
}
fn strings(values: &[&str]) -> OptionValue {
    OptionValue::Strings(values.iter().map(|v| (*v).to_owned()).collect())
}
fn string(v: &str) -> OptionValue { OptionValue::String(v.to_owned()) }
fn text(row: &Row, key: &str) -> String {
    row.get(key).and_then(|v| <&str>::try_from(v).ok()).unwrap_or("").to_owned()
}
fn number(row: &Row, key: &str) -> u64 {
    row.get(key).and_then(|v| u64::try_from(v).ok().or_else(|| u32::try_from(v).ok().map(u64::from))).unwrap_or(0)
}
fn clean(value: &str, multiline: bool) -> String {
    let s = strip_controls(value);
    if multiline { s } else { s.replace(['\n', '\t'], " ") }
}
fn bound_clean(value: &str, max_chars: usize) -> String {
    let bounded: String = value.chars().take(max_chars).collect();
    clean(&bounded, false).trim().to_owned()
}
fn signed_i64(row: &Row, key: &str) -> Option<i64> {
    let v = row.get(key)?;
    i64::try_from(v).ok().or_else(|| i32::try_from(v).ok().map(i64::from))
}
fn unsigned_u64(row: &Row, key: &str) -> Option<u64> {
    let v = row.get(key)?;
    u64::try_from(v).ok().or_else(|| u32::try_from(v).ok().map(u64::from))
}
// dnf5daemon 5.4.x ignores per-repo keys in open_session's config map and
// ConfigRepo::skip_if_unavailable overrides main config when set in the repo
// file. Verify after repo load that an enabled [avalonos] repo actually loaded
// into the sack instead of being silently skipped.
fn check_required_repo_rows(rows: &[Row]) -> Result<()> {
    if rows.len() > MAX_REPO_ROWS {
        return Err(BackendError::Error(format!(
            "repository {REQUIRED_REPO_ID:?} metadata check returned too many entries"
        )));
    }
    let mut matched: Option<&Row> = None;
    for row in rows {
        let Some(raw_id) = row.get("id").and_then(|v| <&str>::try_from(v).ok()) else {
            return Err(BackendError::Error(
                "malformed repository metadata reply: missing or non-string id".into(),
            ));
        };
        if raw_id.len() > MAX_DBUS_FIELD_LEN {
            return Err(BackendError::Error(
                "malformed repository metadata reply: repository id too long".into(),
            ));
        }
        if raw_id == REQUIRED_REPO_ID {
            if matched.is_some() {
                return Err(BackendError::Error(format!(
                    "ambiguous repository metadata reply: duplicate {REQUIRED_REPO_ID:?} entry"
                )));
            }
            matched = Some(row);
        }
    }
    let Some(row) = matched else {
        return Ok(());
    };
    let Some(enabled) = row.get("enabled").and_then(|v| bool::try_from(v).ok()) else {
        return Err(BackendError::Error(format!(
            "malformed repository metadata reply for {REQUIRED_REPO_ID:?}: missing or non-boolean enabled"
        )));
    };
    if !enabled {
        return Ok(());
    }
    let Some(cache_updated) = signed_i64(row, "cache_updated") else {
        return Err(BackendError::Error(format!(
            "malformed repository metadata reply for {REQUIRED_REPO_ID:?}: missing or invalid cache_updated"
        )));
    };
    let Some(pkgs) = unsigned_u64(row, "pkgs") else {
        return Err(BackendError::Error(format!(
            "malformed repository metadata reply for {REQUIRED_REPO_ID:?}: missing or invalid pkgs"
        )));
    };
    if cache_updated <= 0 || pkgs == 0 {
        return Err(BackendError::Error(format!(
            "required repository {REQUIRED_REPO_ID:?} is enabled but could not be loaded (cache_updated={cache_updated}, pkgs={pkgs})"
        )));
    }
    Ok(())
}

// Fedora 44 dnf5daemon 5.4.8 diagnostic for the absent daemon cache.
const ABSENT_CACHE: &str = "Cannot iterate the cache directory: \"/var/cache/dnf5daemon-server\".";
// Only this exact daemon diagnostic is treated as a harmless absent cache.
fn check_expiration(expired: bool, error: &str) -> Result<()> {
    if expired || error == ABSENT_CACHE { return Ok(()); }
    Err(BackendError::Error(clean(&format!("Repository metadata could not be expired: {error}"), true)))
}
fn required_fields(row: &Row) -> Result<(String, String, String)> {
    let fields = (text(row, "name"), text(row, "arch"), text(row, "evr"));
    if [&fields.0, &fields.1, &fields.2].iter().any(|s| s.trim().is_empty() || clean(s, false).trim().is_empty()) {
        return Err(BackendError::Error("incomplete update data: missing name, arch, or evr".into()));
    }
    Ok(fields)
}
// RPM's version comparison: numeric segments compare by magnitude, alpha
// segments lexically, with tilde and caret ordering as in rpmvercmp.
fn rpmvercmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    loop {
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' { i += 1; }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' { j += 1; }
        if a.get(i) == Some(&b'~') || b.get(j) == Some(&b'~') {
            if a.get(i) != Some(&b'~') { return Ordering::Greater; }
            if b.get(j) != Some(&b'~') { return Ordering::Less; }
            i += 1; j += 1; continue;
        }
        if a.get(i) == Some(&b'^') || b.get(j) == Some(&b'^') {
            if i == a.len() { return Ordering::Less; }
            if j == b.len() { return Ordering::Greater; }
            if a[i] != b'^' { return Ordering::Greater; }
            if b[j] != b'^' { return Ordering::Less; }
            i += 1; j += 1; continue;
        }
        if i == a.len() || j == b.len() { return (a.len() - i).cmp(&(b.len() - j)); }
        let numeric = a[i].is_ascii_digit();
        let (start_i, start_j) = (i, j);
        while i < a.len() && if numeric { a[i].is_ascii_digit() } else { a[i].is_ascii_alphabetic() } { i += 1; }
        while j < b.len() && if numeric { b[j].is_ascii_digit() } else { b[j].is_ascii_alphabetic() } { j += 1; }
        if j == start_j { return if numeric { Ordering::Greater } else { Ordering::Less }; }
        let (mut x, mut y) = (&a[start_i..i], &b[start_j..j]);
        if numeric {
            while x.first() == Some(&b'0') { x = &x[1..]; }
            while y.first() == Some(&b'0') { y = &y[1..]; }
            let cmp = x.len().cmp(&y.len()); if cmp != Ordering::Equal { return cmp; }
        }
        let cmp = x.cmp(y); if cmp != Ordering::Equal { return cmp; }
    }
}
fn evrcmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn parts(s: &str) -> (&str, &str, &str) {
        let (epoch, vr) = s.split_once(':').unwrap_or(("0", s));
        let (version, release) = vr.rsplit_once('-').unwrap_or((vr, ""));
        (epoch, version, release)
    }
    let (ae, av, ar) = parts(a); let (be, bv, br) = parts(b);
    rpmvercmp(ae, be).then_with(|| rpmvercmp(av, bv)).then_with(|| rpmvercmp(ar, br))
}
fn merge_updates(avail: Vec<Row>, inst: Vec<Row>, advisories: &HashMap<(String, String), Vec<Advisory>>) -> Result<Vec<UpdateItem>> {
    if avail.is_empty() && !inst.is_empty() { return Err(BackendError::Error("incomplete update data: missing upgrades".into())); }
    let mut installed: HashMap<(String, String), String> = HashMap::new();
    for row in inst {
        let (name, arch, evr) = required_fields(&row)?;
        installed.entry((name, arch)).and_modify(|old| { if evrcmp(&evr, old).is_gt() { *old = evr.clone(); } }).or_insert(evr);
    }
    let mut items = Vec::new();
    // Duplicate available keys are ambiguous; reject them instead of inflating counts.
    let mut seen = std::collections::HashSet::new();
    for p in avail {
        let (name, arch, evr) = required_fields(&p)?;
        let key = (name, arch);
        if !seen.insert(key.clone()) { return Err(BackendError::Error("incomplete update data: duplicate upgrade".into())); }
        let old = installed.get(&key).ok_or_else(|| BackendError::Error("incomplete update data: unmatched upgrade".into()))?;
        items.push(UpdateItem { name: clean(&key.0, false), arch: clean(&key.1, false), installed_evr: clean(old, false), available_evr: clean(&evr, false), repo_id: clean(&text(&p, "repo_id"), false), summary: clean(&text(&p, "summary"), false), download_size: number(&p, "download_size"), advisories: advisories.get(&key).cloned().unwrap_or_default() });
    }
    items.sort_by(|a,b| (&a.name, &a.arch).cmp(&(&b.name, &b.arch)));
    Ok(items)
}

fn advisory_failure(error: &BackendError) -> String {
    let message = error.to_string();
    if message.contains("advisory data unavailable") {
        "advisory data unavailable".into()
    } else {
        clean(&format!("advisory data unavailable: {message}"), true)
    }
}

/// Blocking client for the system dnf5daemon. All calls must run off the UI thread.
pub struct Dnf5DaemonBackend {
    conn: Connection,
    session: Option<OwnedObjectPath>,
    locale: Option<String>,
    pending: Option<TransactionPreview>,
    pending_path: Option<OwnedObjectPath>,
    /// Set when advisory metadata could not be loaded.
    pub advisory_error: String,
    /// Fingerprints of repository keys refused by this client.
    pub refused_keys: Vec<String>,
    events_tx: std::sync::mpsc::Sender<DaemonEvent>,
    events_rx: std::sync::mpsc::Receiver<DaemonEvent>,
    listener: Option<Listener>,
    repo_verified: bool,
    repo_load_error: Option<String>,
    /// Runs immediately before `do_transaction`. Production checks repository keys.
    key_gate: fn() -> std::result::Result<(), String>,
}

fn host_transaction_keys() -> std::result::Result<(), String> {
    sc_helper::repo_keys::ensure_trusted(|prog, args| {
        let stdout = crate::process::run_stdout(prog, args, Duration::from_secs(120)).map_err(|_| ())?;
        if stdout.len() > 1024 * 1024 { return Err(()); }
        Ok(stdout)
    }).map_err(|error| error.message)
}
impl Dnf5DaemonBackend {
    /// Connect to the system bus. Opening the daemon session is lazy.
    pub fn new() -> Result<Self> {
        let conn = Builder::system()
            .and_then(|b| b.method_timeout(Duration::from_millis(TIMEOUT_MS)).build())
            .map_err(|e| BackendError::Unavailable(format!("Cannot reach the system bus: {e}")))?;
        Ok(Self::with_connection(conn, None))
    }
    /// Construct using an existing connection. A transaction checks repository keys.
    pub fn with_connection(conn: Connection, locale: Option<String>) -> Self {
        Self::assemble(conn, locale, host_transaction_keys)
    }
    /// Private-bus tests. They do not consult the host repository keys.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn with_mocked_bus(conn: Connection, locale: Option<String>) -> Self {
        Self::assemble(conn, locale, || Ok(()))
    }
    fn assemble(conn: Connection, locale: Option<String>, key_gate: fn() -> std::result::Result<(), String>) -> Self {
        let (events_tx, events_rx) = std::sync::mpsc::channel();
        Self { conn, session: None, locale, pending: None, pending_path: None, advisory_error: String::new(), refused_keys: Vec::new(), events_tx, events_rx, listener: None, repo_verified: false, repo_load_error: None, key_gate }
    }
    fn proxy<'a>(&'a self, path: &'a str, iface: &'a str) -> Result<Proxy<'a>> {
        Proxy::new(&self.conn, SERVICE, path, iface).map_err(|e| map_error(&e.to_string()))
    }
    fn open(&mut self) -> Result<OwnedObjectPath> {
        if let Some(path) = &self.session { return Ok(path.clone()); }
        let mut args = vec![("load_system_repo", OptionValue::Bool(true)), ("load_available_repos", OptionValue::Bool(true))];
        if let Some(locale) = &self.locale { args.push(("locale", string(locale))); }
        let path: OwnedObjectPath = self.proxy(MANAGER_PATH, IFACE_MANAGER)?.call("open_session", &(options(&args)?,)).map_err(|e| map_error(&e.to_string()))?;
        self.session = Some(path.clone());
        if let Err(error) = self.connect_signals(&path) {
            self.close();
            return Err(error);
        }
        Ok(path)
    }
    fn connect_signals(&mut self, path: &OwnedObjectPath) -> Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        use zbus::{blocking::MessageIterator, message::Type, MatchRule};
        let bus = Proxy::new(&self.conn, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus").map_err(|e| map_error(&e.to_string()))?;
        let owner: String = bus.call("GetNameOwner", &(SERVICE,)).map_err(|e| map_error(&e.to_string()))?;
        let rule = MatchRule::builder().msg_type(Type::Signal).path(path.clone()).map_err(|e| BackendError::Error(e.to_string()))?.build();
        let stream = MessageIterator::for_match_rule(rule, &self.conn, None).map_err(|e| map_error(&e.to_string()))?;
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let conn = self.conn.clone();
        let session = path.to_string();
        let sender = self.events_tx.clone();
        let thread = std::thread::Builder::new().name("uc-dnf-signals".into()).spawn(move || {
            for message in stream {
                let Ok(message) = message else { break; };
                let header = message.header();
                if stop_thread.load(Ordering::Acquire)
                    && header.interface().map(|i| i.as_str()) == Some("org.avalonos.UpdateCenter.Internal")
                    && header.member().map(|m| m.as_str()) == Some("Wake") { break; }
                if header.sender().map(|s| s.as_str()) != Some(owner.as_str()) { continue; }
                let interface = header.interface().map(|i| i.as_str()).unwrap_or("");
                let member = header.member().map(|m| m.as_str()).unwrap_or("");
                match (interface, member) {
                    (IFACE_BASE, "download_add_new") => {
                        if let Ok((p, _id, description, _total)) = message.body().deserialize::<(OwnedObjectPath, u64, String, u64)>() {
                            if p.as_str() == session { let _ = sender.send(DaemonEvent::Progress(clean(&format!("Downloading {description}"), true), None)); }
                        }
                    }
                    (IFACE_BASE, "download_end") => {
                        if let Ok((p, download_id, status, msg)) = message.body().deserialize::<(OwnedObjectPath, String, u32, String)>() {
                            if p.as_str() == session
                                && download_id == REQUIRED_REPO_DOWNLOAD_ID
                                && status != DOWNLOAD_STATUS_SUCCESSFUL
                                && status != DOWNLOAD_STATUS_ALREADYEXISTS
                            {
                                let detail = bound_clean(&msg, MAX_DBUS_FIELD_LEN);
                                let reason = if detail.is_empty() {
                                    format!("required repository {REQUIRED_REPO_ID:?} failed to download metadata (status {status})")
                                } else {
                                    format!("required repository {REQUIRED_REPO_ID:?} failed to download metadata: {detail}")
                                };
                                let _ = sender.send(DaemonEvent::RepoFailed(reason));
                            }
                        }
                    }
                    (IFACE_RPM, "transaction_elem_progress") => {
                        if let Ok((p, nevra, done, total)) = message.body().deserialize::<(OwnedObjectPath, String, u64, u64)>() {
                            if p.as_str() == session { let fraction = if total == 0 { None } else { Some(done as f64 / total as f64) }; let _ = sender.send(DaemonEvent::Progress(clean(&format!("Installing {nevra}"), true), fraction)); }
                        }
                    }
                    (IFACE_BASE, "repo_key_import_request") => {
                        let body = message.body();
                        // dnf5 5.4.9 documents i64. Accept u64 so a wider timestamp still gets confirm_key(false).
                        let parsed = body.deserialize::<(OwnedObjectPath, String, Vec<String>, String, String, i64)>().ok().or_else(|| {
                            body.deserialize::<(OwnedObjectPath, String, Vec<String>, String, String, u64)>().ok().map(|(p, key, users, fingerprint, url, time)| {
                                (p, key, users, fingerprint, url, i64::try_from(time).unwrap_or(i64::MAX))
                            })
                        });
                        match parsed {
                            Some((p, key, _users, fingerprint, url, _time)) if p.as_str() == session => {
                                let refused = if fingerprint.is_empty() { key.clone() } else { fingerprint };
                                let _ = sender.send(DaemonEvent::Progress(clean(&format!("Refused to import repository key {key} ({url}); install it from its package or as admin."), true), None));
                                // confirm_key(false) records the rejection. A failed call is still a refusal:
                                // the key was not imported.
                                let confirm = Proxy::new(&conn, SERVICE, session.as_str(), IFACE_REPO)
                                    .and_then(|repo| repo.call::<_, _, ()>("confirm_key", &(key, false)));
                                match confirm {
                                    Ok(()) | Err(_) => { let _ = sender.send(DaemonEvent::Refused(refused)); }
                                }
                            }
                            Some(_) => {}
                            None => { let _ = sender.send(DaemonEvent::Refused("unreadable repository key".into())); }
                        }
                    }
                    _ => (),
                }
            }
        }).map_err(|e| BackendError::Error(format!("Cannot start dnf5daemon signal listener: {e}")))?;
        self.listener = Some(Listener { stop, thread, path: path.clone() });
        Ok(())
    }
    fn disconnect_signals(&mut self) {
        use std::sync::atomic::Ordering;
        if let Some(listener) = self.listener.take() {
            listener.stop.store(true, Ordering::Release);
            let wake = self.conn.unique_name().map(|name| name.as_str());
            if self.conn.emit_signal(wake, listener.path.as_str(), "org.avalonos.UpdateCenter.Internal", "Wake", &()).is_err() {
                // Closing a disconnected connection also wakes the message iterator.
                let _ = self.conn.clone().close();
            }
            let _ = listener.thread.join();
        }
        while let Ok(event) = self.events_rx.try_recv() {
            match event {
                DaemonEvent::Progress(_, _) => {}
                DaemonEvent::Refused(key) => self.refused_keys.push(key),
                DaemonEvent::RepoFailed(reason) => {
                    if self.repo_load_error.is_none() {
                        self.repo_load_error = Some(reason);
                    }
                }
            }
        }
    }
    /// Collect already-queued listener events without joining the listener.
    fn drain_events_nonblocking(&mut self) {
        while let Ok(event) = self.events_rx.try_recv() {
            match event {
                DaemonEvent::Progress(_, _) => {}
                DaemonEvent::Refused(key) => self.refused_keys.push(key),
                DaemonEvent::RepoFailed(reason) => if self.repo_load_error.is_none() { self.repo_load_error = Some(reason); },
            }
        }
    }
    /// A refused key or a recorded [avalonos] failure taints the session; never commit on it.
    fn session_taint(&self) -> Option<String> {
        if let Some(key) = self.refused_keys.last() { return Some(format!("repository key not trusted/imported: {}", clean(key, false))); }
        self.repo_load_error.clone()
    }
    fn abort_commit(&mut self, path: Option<&OwnedObjectPath>, message: String) -> BackendError {
        if let Some(path) = path { if let Ok(proxy) = self.proxy(path.as_str(), IFACE_GOAL) { let _ = proxy.call::<_, _, ()>("reset", &()); } }
        self.close();
        BackendError::Error(message)
    }
    fn verify_required_repo(&mut self, path: &str) -> Result<()> {
        let args = options(&[
            ("enable_disable", string("all")),
            ("patterns", strings(&[REQUIRED_REPO_ID])),
            ("repo_attrs", strings(&REPO_ATTRS)),
            ("interactive", OptionValue::Bool(true)),
        ])?;
        let rows: Vec<Row> = self
            .proxy(path, IFACE_REPO)?
            .call("list", &(args,))
            .map_err(|e| map_error(&e.to_string()))?;
        check_required_repo_rows(&rows)?;
        self.repo_verified = true;
        Ok(())
    }
    fn finish_query<T>(&mut self, result: Result<T>) -> Result<T> {
        // The wake signal follows the method reply on the bus; join the listener
        // before inspecting its queue so earlier refusal/repo-failure signals are observed.
        self.disconnect_signals();
        if let Some(key) = self.refused_keys.last() {
            let message = format!("repository key not trusted/imported: {}", clean(key, false));
            self.close();
            return Err(BackendError::Error(message));
        }
        if let Some(reason) = self.repo_load_error.take() {
            self.close();
            return Err(BackendError::Error(reason));
        }
        if result.is_err() && !self.repo_verified {
            self.close();
        }
        result
    }
    fn list(&self, path: &str, args: &[(&str, OptionValue)]) -> Result<Vec<Row>> {
        self.proxy(path, IFACE_RPM)?.call("list", &(options(args)?,)).map_err(|e| map_error(&e.to_string()))
    }
    fn advisories(&self, path: &str, names: &[String]) -> Result<HashMap<(String, String), Vec<Advisory>>> {
        let mut args = vec![("advisory_attrs", strings(&ADVISORY_ATTRS)), ("availability", string("updates"))];
        if !names.is_empty() { args.push(("contains_pkgs", OptionValue::Strings(names.to_vec()))); }
        let rows: Vec<Row> = self.proxy(path, IFACE_ADVISORY)?.call("list", &(options(&args)?,)).map_err(|e| BackendError::Error(clean(&format!("advisory data unavailable: {e}"), true)))?;
        let mut out: HashMap<(String, String), Vec<Advisory>> = HashMap::new();
        for row in rows {
            let raw_severity = text(&row, "severity");
            let severity = if raw_severity.eq_ignore_ascii_case("none") { String::new() } else { let mut chars = raw_severity.to_lowercase().chars().collect::<Vec<_>>(); if let Some(first) = chars.first_mut() { *first = first.to_ascii_uppercase(); } chars.into_iter().collect() };
            let mut id = text(&row, "name"); if id.is_empty() { id = text(&row, "advisoryid"); }
            let advisory = Advisory { advisory_id: clean(&id, false), r#type: clean(&text(&row, "type"), false), severity: clean(&severity, false), title: clean(&text(&row, "title"), false) };
            let collections: Vec<Row> = row.get("collections").and_then(|v| v.try_clone().ok()).and_then(|v| Vec::try_from(v).ok()).ok_or_else(|| BackendError::Error("advisory data unavailable: malformed collections".into()))?;
            for collection in collections {
                let packages: Vec<Row> = collection.get("packages").and_then(|v| v.try_clone().ok()).and_then(|v| Vec::try_from(v).ok()).ok_or_else(|| BackendError::Error("advisory data unavailable: malformed packages".into()))?;
                for pkg in packages { let mut name = text(&pkg, "n"); if name.is_empty() { name = text(&pkg, "name"); } let mut arch = text(&pkg, "a"); if arch.is_empty() { arch = text(&pkg, "arch"); } if name.trim().is_empty() || arch.trim().is_empty() { return Err(BackendError::Error("advisory data unavailable: malformed package".into())); } let list = out.entry((name, arch)).or_default(); if !list.contains(&advisory) { list.push(advisory.clone()); } }
            }
        }
        Ok(out)
    }
    fn preview(&mut self, specs: &[String], full: bool) -> Result<TransactionPreview> {
        self.cancel_preview();
        self.refused_keys.clear();
        let path = self.open()?;
        if self.listener.is_none() { self.connect_signals(&path)?; }
        let result = (|| {
        if !self.repo_verified { self.verify_required_repo(path.as_str())?; }
        let interactive = options(&[("interactive", OptionValue::Bool(true))])?;
        self.proxy(path.as_str(), IFACE_RPM)?.call::<_, _, ()>("upgrade", &(specs, &interactive)).map_err(|e| map_error(&e.to_string()))?;
        let reply = self.proxy(path.as_str(), IFACE_GOAL)?.call_method("resolve", &(interactive,)).map_err(|e| map_error(&e.to_string()))?;
        let (raw, status) = match reply.body().deserialize::<(Vec<RawTransaction>, u32)>() {
            Ok((raw, status)) => (raw, i64::from(status)),
            Err(_) => {
                let (raw, status): (Vec<RawTransaction>, i32) = reply.body().deserialize().map_err(|e| BackendError::Error(e.to_string()))?;
                (raw, i64::from(status))
            }
        };
        let items: Vec<_> = raw.into_iter().map(|(object_type, action, _, _, obj)| TransactionItem { object_type: clean(&object_type, false), action: clean(&action, false), name: clean(&text(&obj, "name"), false), evr: clean(&text(&obj, "evr"), false), arch: clean(&text(&obj, "arch"), false) }).collect();
        let preview = if status >= 2 {
            let problems: Vec<String> = self.proxy(path.as_str(), IFACE_GOAL)?.call("get_transaction_problems_string", &()).map_err(|e| map_error(&e.to_string()))?;
            let _: () = self.proxy(path.as_str(), IFACE_GOAL)?.call("reset", &()).map_err(|e| map_error(&e.to_string()))?;
            TransactionPreview { ok: false, items, problems: problems.iter().map(|p| clean(p, true)).collect(), ..Default::default() }
        } else {
            let (needs_confirm, beyond_selection) = backend::classify_preview(&items, specs, full);
            self.pending_path = Some(path.clone());
            TransactionPreview { ok: true, items, needs_confirm, beyond_selection, problems: vec![] }
        };
        self.pending = Some(preview.clone()); Ok(preview)
        })();
        // Drain a key prompt from resolve before reporting success, then keep a
        // listener so commit can still refuse a later prompt.
        let result = self.finish_query(result);
        if result.is_ok() && self.listener.is_none() {
            if let Err(error) = self.connect_signals(&path) { self.cancel_preview(); return Err(error); }
        }
        result
    }
}

impl Backend for Dnf5DaemonBackend {
    fn advisory_error(&self) -> &str { &self.advisory_error }

    fn refresh(&mut self, mut progress: Option<&mut Progress<'_>>) -> Result<()> {
        self.close();
        self.refused_keys.clear();
        let path = self.open()?;
        if let Some(cb) = progress.as_deref_mut() { cb("Loading repositories", None); }
        let result = (|| {
            let proxy = self.proxy(path.as_str(), IFACE_BASE)?;
            let (expired, error): (bool, String) = proxy.call("clean_with_options", &("expire-cache", options(&[("interactive", OptionValue::Bool(true))])?)).map_err(|e| map_error(&e.to_string()))?;
            check_expiration(expired, &error)?;
            let ok: bool = proxy.call("read_all_repos", &()).map_err(|e| map_error(&e.to_string()))?;
            drop(proxy);
            if !ok { return Err(BackendError::Error("Some repositories could not be loaded.".into())); }
            self.verify_required_repo(path.as_str())?;
            Ok(())
        })();
        let result = self.finish_query(result);
        if result.is_err() { self.close(); }
        result
    }
    fn list_updates(&mut self) -> Result<Vec<UpdateItem>> {
        let path = self.open()?;
        if self.listener.is_none() { self.connect_signals(&path)?; }
        let result = (|| {
        if !self.repo_verified { self.verify_required_repo(path.as_str())?; }
        let avail = self.list(path.as_str(), &[("package_attrs", strings(&LIST_ATTRS)), ("scope", string("upgrades")), ("latest_limit", OptionValue::Int(1))])?;
        let inst = self.list(path.as_str(), &[("package_attrs", strings(&["name", "arch", "evr"])), ("scope", string("upgradable"))])?;
        let advisories = match self.advisories(path.as_str(), &[]) { Ok(a) => { self.advisory_error.clear(); a }, Err(error) => { self.advisory_error = advisory_failure(&error); HashMap::new() } };
        merge_updates(avail, inst, &advisories)
        })();
        self.finish_query(result)
    }
    fn package_info(&mut self, key: &str) -> Result<PackageInfo> {
        let (name, arch) = key.rsplit_once('.').filter(|(n,_)| !n.is_empty()).ok_or_else(|| BackendError::Error(format!("Bad package key {key:?}")))?;
        self.refused_keys.clear();
        let path = self.open()?;
        if self.listener.is_none() { self.connect_signals(&path)?; }
        let result = (|| {
        if !self.repo_verified { self.verify_required_repo(path.as_str())?; }
        let common = || vec![("patterns", OptionValue::Strings(vec![name.into()])), ("with_provides", OptionValue::Bool(false)), ("with_filenames", OptionValue::Bool(false)), ("with_binaries", OptionValue::Bool(false)), ("with_src", OptionValue::Bool(false)), ("icase", OptionValue::Bool(false))];
        let mut args = common(); args.extend([("package_attrs", strings(&INFO_ATTRS)), ("scope", string("upgrades")), ("latest_limit", OptionValue::Int(1))]);
        let avail = self.list(path.as_str(), &args)?;
        let mut args = common(); args.extend([("package_attrs", strings(&["name", "arch", "evr", "changelogs"])), ("scope", string("installed"))]);
        let inst = self.list(path.as_str(), &args)?;
        let available = avail.iter().find(|p| text(p, "name") == name && text(p, "arch") == arch).ok_or_else(|| BackendError::Error(format!("No update available for {key}")))?;
        let installed = inst.iter().find(|p| text(p, "name") == name && text(p, "arch") == arch);
        let advisories = self.advisories(path.as_str(), &[name.into()]).map_err(|e| BackendError::Error(advisory_failure(&e)))?.remove(&(name.into(), arch.into())).unwrap_or_default();
        fn changes(p: &Row) -> Vec<ChangelogEntry> {
            let raw: Vec<(i64, String, String)> = p.get("changelogs").and_then(|v| {
                v.try_clone().ok().and_then(|v| Vec::try_from(v).ok()).or_else(|| {
                    let unsigned: Vec<(u64, String, String)> = Vec::try_from(v.try_clone().ok()?).ok()?;
                    Some(unsigned.into_iter().map(|(t, a, s)| (i64::try_from(t).unwrap_or(i64::MAX), a, s)).collect())
                })
            }).unwrap_or_default();
            let mut out: Vec<_> = raw.into_iter().take(20).map(|(timestamp, author, text)| ChangelogEntry { timestamp, author: clean(&author, false), text: clean(&text, true) }).collect();
            out.sort_by(|a,b| b.timestamp.cmp(&a.timestamp)); out
        }
        let mut changelog = changes(available); let mut source = "available";
        if changelog.is_empty() { if let Some(row) = installed { changelog = changes(row); if !changelog.is_empty() { source = "installed"; } } }
        Ok(PackageInfo { name: clean(name, false), arch: clean(arch, false), installed_evr: installed.map(|p| clean(&text(p, "evr"), false)).unwrap_or_default(), available_evr: clean(&text(available, "evr"), false), repo_id: clean(&text(available, "repo_id"), false), summary: clean(&text(available, "summary"), false), description: clean(&text(available, "description"), true), url: clean(&text(available, "url"), false), license: clean(&text(available, "license"), false), download_size: number(available, "download_size"), install_size: number(available, "install_size"), changelog, advisories, changelog_source: source.into() })
        })();
        self.finish_query(result)
    }
    fn preview_update(&mut self, keys: &[String]) -> Result<TransactionPreview> {
        let keys = validate_keys(keys)?;
        if keys.is_empty() { return Ok(TransactionPreview { problems: vec!["No packages selected.".into()], ..Default::default() }); }
        self.preview(&keys, false)
    }
    fn preview_full_update(&mut self) -> Result<TransactionPreview> { self.preview(&[], true) }
    fn commit_preview(&mut self, progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> {
        let preview = self.pending.take().ok_or_else(|| BackendError::Error("No pending preview".into()))?;
        let path = self.pending_path.take();
        if !preview.ok { return Err(BackendError::Error("Cannot commit a failed preview".into())); }
        if !self.repo_verified {
            if let Some(path) = &path { if let Ok(proxy) = self.proxy(path.as_str(), IFACE_GOAL) { let _ = proxy.call::<_, _, ()>("reset", &()); } }
            return Err(BackendError::Error(format!("required repository {REQUIRED_REPO_ID:?} was not verified")));
        }
        // A failure signal can arrive after the preview; check before reporting
        // "Nothing to update." or starting a transaction (rrg2 High).
        self.drain_events_nonblocking();
        if let Some(message) = self.session_taint() { return Err(self.abort_commit(path.as_ref(), message)); }
        let mut pkgs: Vec<String> = preview.items.iter().filter(|it| it.object_type == "Package" && (it.action == "Upgrade" || it.action == "Install")).map(|it| format!("{}-{}.{}", it.name, it.evr, it.arch)).collect();
        if pkgs.is_empty() { if let Some(path) = path { if let Ok(proxy) = self.proxy(path.as_str(), IFACE_GOAL) { let _ = proxy.call::<_, _, ()>("reset", &()); } } return Ok(TransactionResult { ok: true, message: "Nothing to update.".into(), ..Default::default() }); }
        if let Err(message) = (self.key_gate)() {
            if let Some(path) = &path { if let Ok(proxy) = self.proxy(path.as_str(), IFACE_GOAL) { let _ = proxy.call::<_, _, ()>("reset", &()); } }
            return Err(BackendError::Error(message));
        }
        // Re-verify immediately before the transaction: the repo must still be
        // loaded and no failure may have been recorded during the key gate.
        if let Some(p) = path.clone() {
            if let Err(error) = self.verify_required_repo(p.as_str()) { return Err(self.abort_commit(Some(&p), error.to_string())); }
        }
        self.drain_events_nonblocking();
        if let Some(message) = self.session_taint() { return Err(self.abort_commit(path.as_ref(), message)); }
        let mut progress = progress;
        if let Some(cb) = progress.as_deref_mut() { cb("Waiting for administrator authorization", None); }
        let path = path.ok_or_else(|| BackendError::Error("No pending preview".into()))?;
        let conn = self.conn.clone();
        let opts = options(&[("interactive", OptionValue::Bool(true)), ("comment", string(COMMENT))])?;
        let state = crate::helper_shutdown::transaction_state();
        let mut running = state.lock().map_err(|_| BackendError::Error("Transaction state unavailable".into()))?;
        *running = true;
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        // A callback panic must not let the worker close the session while the
        // daemon is still applying a transaction. Defer unwinding until the
        // method reply has arrived and session cleanup has finished.
        let mut callback_panic = None;
        std::thread::spawn(move || {
            let result = Proxy::new(&conn, SERVICE, path.as_str(), IFACE_GOAL)
                .and_then(|proxy| proxy.call::<_, _, ()>("do_transaction", &(opts,)))
                .map_err(|e| map_error(&e.to_string()));
            let _ = done_tx.send(result);
        });
        let result = loop {
            match done_rx.try_recv() {
                Ok(result) => break result,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => break Err(BackendError::Error("dnf5daemon transaction disconnected".into())),
                Err(std::sync::mpsc::TryRecvError::Empty) => (),
            }
            match self.events_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(DaemonEvent::Progress(message, fraction)) => if callback_panic.is_none() { if let Some(cb) = progress.as_deref_mut() { callback_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(&message, fraction))).err(); } },
                Ok(DaemonEvent::Refused(key)) => self.refused_keys.push(key),
                Ok(DaemonEvent::RepoFailed(reason)) => if self.repo_load_error.is_none() { self.repo_load_error = Some(reason); },
                Err(_) => (),
            }
        };
        while let Ok(event) = self.events_rx.try_recv() {
            match event {
                DaemonEvent::Progress(message, fraction) => if callback_panic.is_none() { if let Some(cb) = progress.as_deref_mut() { callback_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(&message, fraction))).err(); } },
                DaemonEvent::Refused(key) => self.refused_keys.push(key),
                DaemonEvent::RepoFailed(reason) => if self.repo_load_error.is_none() { self.repo_load_error = Some(reason); },
            }
        }
        *running = false;
        drop(running);
        // Join the listener and drain it before reading the failure state, so a
        // signal delivered just before the transaction reply is not lost (rrg2 M1).
        self.disconnect_signals();
        let repo_error = self.repo_load_error.take();
        self.close();
        if let Some(panic) = callback_panic { std::panic::resume_unwind(panic); }
        if let Some(key) = self.refused_keys.last() { return Err(BackendError::Error(format!("repository key not trusted/imported: {}", clean(key, false)))); }
        if let Some(reason) = repo_error { return Err(BackendError::Error(reason)); }
        result?;
        pkgs.sort(); Ok(TransactionResult { ok: true, message: format!("Updated {} package(s).", pkgs.len()), upgraded: pkgs, details: vec![] })
    }
    fn cancel_preview(&mut self) { self.pending = None; if let Some(path) = self.pending_path.take() { if let Ok(proxy) = self.proxy(path.as_str(), IFACE_GOAL) { let _ = proxy.call::<_, _, ()>("reset", &()); } } }
    fn update_packages(&mut self, keys: &[String], progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> {
        let p = self.preview_update(keys)?; if !p.ok { return Ok(TransactionResult { message: "Dependency resolution failed.".into(), details: p.problems, ..Default::default() }); } self.commit_preview(progress)
    }
    fn full_system_update(&mut self, progress: Option<&mut Progress<'_>>) -> Result<TransactionResult> {
        let p = self.preview_full_update()?; if !p.ok { return Ok(TransactionResult { message: "Dependency resolution failed.".into(), details: p.problems, ..Default::default() }); } self.commit_preview(progress)
    }
    fn close(&mut self) { self.pending = None; self.pending_path = None; self.repo_verified = false; self.repo_load_error = None; self.disconnect_signals(); if let Some(path) = self.session.take() { if let Ok(proxy) = self.proxy(MANAGER_PATH, IFACE_MANAGER) { let _ = proxy.call::<_, _, bool>("close_session", &(path,)); } } }
}
impl Drop for Dnf5DaemonBackend { fn drop(&mut self) { self.close(); } }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_rows_and_cache_failure_are_errors() {
        fn row(name: &str, arch: &str, evr: &str) -> Row {
            [("name", name), ("arch", arch), ("evr", evr)].into_iter().map(|(k, v)| (k.to_owned(), OwnedValue::try_from(Value::from(v.to_owned())).unwrap())).collect()
        }
        assert!(merge_updates(vec![row("pkg", "x86_64", "2")], vec![], &HashMap::new()).unwrap_err().to_string().contains("incomplete update data"));
        assert!(merge_updates(vec![row("pkg", "", "2")], vec![], &HashMap::new()).is_err());
        assert!(merge_updates(vec![], vec![], &HashMap::new()).unwrap().is_empty());
        assert!(merge_updates(vec![], vec![row("kernel-core", "x86_64", "1")], &HashMap::new()).is_err());
        let kernels = vec![row("kernel-core", "x86_64", "6.9-1"), row("kernel-core", "x86_64", "6.10-2"), row("kernel-core", "x86_64", "6.10-1")];
        let updates = merge_updates(vec![row("kernel-core", "x86_64", "6.11-1")], kernels, &HashMap::new()).unwrap();
        assert_eq!(updates[0].installed_evr, "6.10-2");
        assert!(merge_updates(vec![row("pkg", "x86_64", "2"), row("pkg", "x86_64", "2")], vec![row("pkg", "x86_64", "1")], &HashMap::new()).is_err());
        assert!(required_fields(&row("\u{1b}", "x86_64", "1")).is_err());
        let mut wrong = row("pkg", "x86_64", "1"); wrong.insert("evr".into(), OwnedValue::from(5u32)); assert!(required_fields(&wrong).is_err());
        assert!(evrcmp("1:1-1", "0:99-9").is_gt());
        assert!(evrcmp("1.0~rc1", "1.0").is_lt());
        assert!(evrcmp("1.0^git", "1.0").is_gt());
        assert!(check_expiration(false, "permission denied").is_err());
        assert!(check_expiration(false, ABSENT_CACHE).is_ok());
        assert!(check_expiration(false, &format!("{ABSENT_CACHE} Permission denied")).is_err());
        assert!(check_expiration(false, "Cannot iterate the cache directory: \"/var/cache/other\".").is_err());
        assert!(check_expiration(false, "").is_err());
        assert!(check_expiration(false, "Cache directory does not exist").is_err());
        assert!(check_expiration(false, "Cache directory does not exist: permission denied").is_err());
    }
    #[test]
    fn advisory_failure_strips_controls_from_unprefixed_errors() {
        let error = BackendError::Error("bad\x1b]0;title\x07".into());
        assert_eq!(advisory_failure(&error), "advisory data unavailable: bad]0;title");
        let error = BackendError::Error("advisory data unavailable: remote error".into());
        assert_eq!(advisory_failure(&error), "advisory data unavailable");
    }
    #[test]
    fn required_repo_validation_fails_closed_on_unloaded_or_malformed_rows() {
        fn repo_row(id: &str, enabled: bool, cache_updated: i64, pkgs: u64) -> Row {
            let mut row = Row::new();
            row.insert("id".into(), OwnedValue::try_from(Value::from(id.to_owned())).unwrap());
            row.insert("enabled".into(), OwnedValue::from(enabled));
            row.insert("cache_updated".into(), OwnedValue::from(cache_updated));
            row.insert("pkgs".into(), OwnedValue::from(pkgs));
            row
        }
        assert!(check_required_repo_rows(&[repo_row("avalonos", true, 1_700_000_000, 12)]).is_ok());
        assert!(check_required_repo_rows(&[repo_row("avalonos", false, -1, 0)]).is_ok());
        assert!(check_required_repo_rows(&[]).is_ok());
        assert!(check_required_repo_rows(&[repo_row("updates", true, -1, 0)]).is_ok());
        assert!(check_required_repo_rows(&[repo_row("avalonos", true, -1, 0)]).unwrap_err().to_string().contains("could not be loaded"));
        assert!(check_required_repo_rows(&[repo_row("avalonos", true, 1_700_000_000, 0)]).unwrap_err().to_string().contains("could not be loaded"));
        assert!(check_required_repo_rows(&[repo_row("avalonos", true, 0, 5)]).unwrap_err().to_string().contains("could not be loaded"));
        assert!(check_required_repo_rows(&[
            repo_row("avalonos", true, 1_700_000_000, 12),
            repo_row("avalonos", true, 1_700_000_000, 12),
        ]).is_err());
        let too_many: Vec<Row> = (0..=MAX_REPO_ROWS).map(|i| repo_row(&format!("r{i}"), true, 1, 1)).collect();
        assert!(check_required_repo_rows(&too_many).is_err());
        let long_id = "a".repeat(MAX_DBUS_FIELD_LEN + 1);
        assert!(check_required_repo_rows(&[repo_row(&long_id, true, 1, 1)]).is_err());
        let mut bad_id = repo_row("avalonos", true, 1, 1);
        bad_id.insert("id".into(), OwnedValue::from(7u32));
        assert!(check_required_repo_rows(&[bad_id]).is_err());
        let mut bad_enabled = repo_row("avalonos", true, 1, 1);
        bad_enabled.insert("enabled".into(), OwnedValue::try_from(Value::from("true".to_owned())).unwrap());
        assert!(check_required_repo_rows(&[bad_enabled]).is_err());
        let mut bad_cache = repo_row("avalonos", true, 1, 1);
        bad_cache.insert("cache_updated".into(), OwnedValue::try_from(Value::from("123".to_owned())).unwrap());
        assert!(check_required_repo_rows(&[bad_cache]).is_err());
        let mut bad_pkgs = repo_row("avalonos", true, 1, 1);
        bad_pkgs.insert("pkgs".into(), OwnedValue::from(-1i64));
        assert!(check_required_repo_rows(&[bad_pkgs]).is_err());
        let noisy = format!("err\x1b]0;title\x07\n{}", "x".repeat(MAX_DBUS_FIELD_LEN + 50));
        let cleaned = bound_clean(&noisy, MAX_DBUS_FIELD_LEN);
        assert!(cleaned.chars().count() <= MAX_DBUS_FIELD_LEN);
        assert!(!cleaned.contains('\x1b') && !cleaned.contains('\x07') && !cleaned.contains('\n'));
    }
}
