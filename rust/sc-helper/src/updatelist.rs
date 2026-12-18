//! Enriched read-only update listing and package detail queries via root `dnf5`.
//!
//! Used by `sc-update-list` for the `list-updates` and `package-info` verbs.
//! Never passes `-y`, never imports repository keys, and fails closed with
//! `repo-failed` on any repository, metadata, signature, or key-prompt error.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::time::{Duration, Instant};
use serde::{Deserialize, Serialize};
use crate::autoupdate::core::{self, CoreError, Runner};
use crate::rpm_parse::{parse_rpm, repo, token, Rpm};

pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(165);
const SCAN_MAX_TIMEOUT: Duration = Duration::from_secs(120);
pub const REQUEST_MAX_BYTES: usize = 4096;
pub const MAX_PACKAGES: usize = 200;
pub const MAX_ADVISORIES: usize = 20;
pub const MAX_CHANGELOG_ENTRIES: usize = 20;
pub const MAX_SHORT_STR: usize = 256;
pub const MAX_LONG_STR: usize = 4096;
pub const MAX_REPLY_BYTES: usize = 512 * 1024;
const MAX_RAW_ADVISORIES: usize = 10_000;
const MAX_PKG_NAME_BYTES: usize = 128;
const MAX_RPM_NAME_BYTES: usize = 255;
const MAX_ADVISORY_NEVRA_BYTES: usize = 512;
const MAX_ARCH_BYTES: usize = 16;

pub const INSTALLED_QF: &str = "--queryformat=%{name}\\t%{arch}\\t%{evr}\\n";
pub const UPGRADES_ENRICHED_QF: &str =
    "--queryformat=%{name}\\t%{arch}\\t%{evr}\\t%{repoid}\\t%{downloadsize}\\t%{summary}\\n";
pub const PKG_INFO_HEADER_QF: &str =
    "--queryformat=%{name}\\t%{arch}\\t%{evr}\\t%{repoid}\\t%{downloadsize}\\t%{installsize}\\t%{url}\\t%{license}\\t%{summary}\\n";
pub const PKG_INFO_DESC_QF: &str = "--queryformat=%{description}\\n";

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRequest {}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageInfoRequest {
    pub name: String,
    pub arch: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    pub advisory_id: String,
    pub r#type: String,
    pub severity: String,
    pub title: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingPackage {
    pub name: String,
    pub arch: String,
    pub installed_evr: String,
    pub available_evr: String,
    pub repo: String,
    pub action: String,
    pub summary: String,
    pub download_size: u64,
    pub advisories: Vec<Advisory>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingList {
    pub count: usize,
    pub packages: Vec<PendingPackage>,
    pub advisory_error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChangelogEntry {
    pub timestamp: i64,
    pub author: String,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackageInfo {
    pub name: String,
    pub arch: String,
    pub installed_evr: String,
    pub available_evr: String,
    pub repo: String,
    pub summary: String,
    pub description: String,
    pub url: String,
    pub license: String,
    pub download_size: u64,
    pub install_size: u64,
    pub changelog: Vec<ChangelogEntry>,
    pub advisories: Vec<Advisory>,
    pub changelog_source: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerbOutcome {
    pub ok: bool,
    pub code: &'static str,
    pub detail: serde_json::Value,
    pub exit: i32,
}

impl VerbOutcome {
    pub fn err(code: &'static str, message: &str, exit: i32) -> Self {
        Self {
            ok: false,
            code,
            detail: serde_json::json!(sanitize_single_line(message, MAX_SHORT_STR)),
            exit,
        }
    }

    pub fn ok_bounded<T: Serialize>(value: &T) -> Self {
        let detail = match serde_json::to_value(value) {
            Ok(v) => v,
            Err(_) => {
                return Self::err(
                    "resolve-failed",
                    "Unable to encode response",
                    core::EXIT_FAIL,
                )
            }
        };
        let envelope = serde_json::json!({
            "type": "result",
            "ok": true,
            "code": "ok",
            "detail": &detail,
        });
        let encoded = match serde_json::to_vec(&envelope) {
            Ok(b) => b,
            Err(_) => {
                return Self::err(
                    "resolve-failed",
                    "Unable to encode response",
                    core::EXIT_FAIL,
                )
            }
        };
        // Account for the trailing '\n' emitted by core::result.
        let Some(total_len) = encoded.len().checked_add(1) else {
            return Self::err("output-limit", "Output limit exceeded", core::EXIT_FAIL);
        };
        if total_len > MAX_REPLY_BYTES {
            return Self::err("output-limit", "Output limit exceeded", core::EXIT_FAIL);
        }
        Self {
            ok: true,
            code: "ok",
            detail,
            exit: core::EXIT_OK,
        }
    }
}

#[derive(Debug)]
pub enum ListError {
    InvalidInput(&'static str),
    NoUpdate(String),
    RepoFailed(String),
    OutputLimit,
    Timeout,
    Unauthorized,
    ResolveFailed(&'static str),
}

pub fn error_to_outcome(err: ListError) -> VerbOutcome {
    match err {
        ListError::InvalidInput(msg) => VerbOutcome::err("invalid-input", msg, core::EXIT_INVALID),
        ListError::NoUpdate(msg) => VerbOutcome::err("no-update", &msg, core::EXIT_FAIL),
        ListError::RepoFailed(msg) => VerbOutcome::err("repo-failed", &msg, core::EXIT_FAIL),
        ListError::OutputLimit => {
            VerbOutcome::err("output-limit", "Output limit exceeded", core::EXIT_FAIL)
        }
        ListError::Timeout => VerbOutcome::err("resolve-failed", "Timed out", core::EXIT_FAIL),
        ListError::Unauthorized => VerbOutcome::err(
            "unauthorized",
            "Caller authorization failed",
            core::EXIT_FAIL,
        ),
        ListError::ResolveFailed(msg) => VerbOutcome::err("resolve-failed", msg, core::EXIT_FAIL),
    }
}

fn is_bidi_or_separator(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}'
    )
}

pub fn is_forbidden_single_line(c: char) -> bool {
    c.is_control() || is_bidi_or_separator(c)
}

pub fn is_forbidden_multiline(c: char) -> bool {
    (c.is_control() && c != '\n') || is_bidi_or_separator(c)
}

/// Sanitize a single-line string: replace line breaks/tabs with spaces, strip
/// all other control and bidi characters, trim ends, and cap at `max_bytes`
/// on a UTF-8 character boundary.
pub fn sanitize_single_line(s: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let mapped = match c {
            '\n' | '\r' | '\t' => Some(' '),
            c if is_forbidden_single_line(c) => None,
            c => Some(c),
        };
        let Some(ch) = mapped else { continue };
        let Some(next_len) = out.len().checked_add(ch.len_utf8()) else {
            break;
        };
        if next_len > max_bytes {
            break;
        }
        out.push(ch);
    }
    let trimmed = out.trim();
    if trimmed.len() == out.len() {
        out
    } else {
        trimmed.to_owned()
    }
}

/// Sanitize multiline text (`description` or `changelog[].text`): normalize
/// `\r\n` and `\r` to `\n`, replace `\t` with space, strip all other control
/// and bidi characters, and cap at `max_bytes` on a UTF-8 character boundary.
pub fn sanitize_multiline(s: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let mapped = match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                Some('\n')
            }
            '\n' => Some('\n'),
            '\t' => Some(' '),
            c if is_forbidden_multiline(c) => None,
            c => Some(c),
        };
        let Some(ch) = mapped else { continue };
        let Some(next_len) = out.len().checked_add(ch.len_utf8()) else {
            break;
        };
        if next_len > max_bytes {
            break;
        }
        out.push(ch);
    }
    while out.ends_with('\n') {
        out.pop();
    }
    out
}

fn valid_rpm_name_bounded(name: &str, max_bytes: usize) -> bool {
    if name.is_empty()
        || name.len() > max_bytes
        || name.starts_with('-')
        || name == "."
        || name == ".."
    {
        return false;
    }
    if name.to_ascii_lowercase().ends_with(".rpm") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

pub fn valid_pkg_name(name: &str) -> bool {
    valid_rpm_name_bounded(name, MAX_PKG_NAME_BYTES)
}

pub fn valid_arch(arch: &str) -> bool {
    !arch.is_empty()
        && arch.len() <= MAX_ARCH_BYTES
        && !arch.eq_ignore_ascii_case("rpm")
        && !arch.eq_ignore_ascii_case("src")
        && !arch.eq_ignore_ascii_case("nosrc")
        && arch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn valid_advisory_arch(arch: &str) -> bool {
    !arch.is_empty()
        && arch.len() <= MAX_ARCH_BYTES
        && !arch.eq_ignore_ascii_case("rpm")
        && arch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn valid_evr(evr: &str) -> bool {
    token(evr, ":~^", MAX_SHORT_STR)
}

pub fn read_request_bytes(reader: impl Read, max: usize) -> Result<Vec<u8>, ListError> {
    let limit = u64::try_from(max)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or(ListError::InvalidInput("Invalid request"))?;
    let mut bytes = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| ListError::InvalidInput("Invalid request"))?;
    if bytes.len() > max {
        return Err(ListError::InvalidInput("Invalid request"));
    }
    Ok(bytes)
}

pub fn parse_list_request(bytes: &[u8]) -> Result<ListRequest, ListError> {
    if bytes.len() > REQUEST_MAX_BYTES {
        return Err(ListError::InvalidInput("Invalid request"));
    }
    serde_json::from_slice(bytes).map_err(|_| ListError::InvalidInput("Invalid request"))
}

pub fn parse_package_info_request(bytes: &[u8]) -> Result<PackageInfoRequest, ListError> {
    if bytes.len() > REQUEST_MAX_BYTES {
        return Err(ListError::InvalidInput("Invalid request"));
    }
    let req: PackageInfoRequest =
        serde_json::from_slice(bytes).map_err(|_| ListError::InvalidInput("Invalid request"))?;
    validate_package_info_request(&req)?;
    Ok(req)
}

pub fn validate_package_info_request(req: &PackageInfoRequest) -> Result<(), ListError> {
    if !valid_pkg_name(&req.name) || !valid_arch(&req.arch) {
        return Err(ListError::InvalidInput("Invalid package name or architecture"));
    }
    Ok(())
}

/// Build read-only `dnf5` argv with mandatory avalonos/TLS/non-interactive flags.
/// Never passes `-y`.
pub fn dnf_readonly(tail: &[&str]) -> Vec<String> {
    let mut argv = Vec::with_capacity(tail.len().saturating_add(3));
    argv.push("--setopt=avalonos.skip_if_unavailable=0".to_owned());
    argv.push("--setopt=sslverify=1".to_owned());
    argv.push("--assumeno".to_owned());
    for item in tail {
        argv.push((*item).to_owned());
    }
    argv
}

/// Build read-only `dnf5` argv pinned to already-loaded repository metadata so
/// sequential queries observe a consistent snapshot. Never passes `-y`.
pub fn dnf_readonly_cached(tail: &[&str]) -> Vec<String> {
    let mut pinned = Vec::with_capacity(tail.len().saturating_add(2));
    pinned.push("--setopt=cacheonly=metadata");
    pinned.push("--setopt=metadata_expire=never");
    pinned.extend_from_slice(tail);
    dnf_readonly(&pinned)
}

fn extract_quoted_repo_id(line: &str, marker: &str) -> Option<String> {
    let lower_line = line.to_ascii_lowercase();
    let lower_marker = marker.to_ascii_lowercase();
    let idx = lower_line.find(&lower_marker)?;
    // ASCII case conversion preserves byte offsets for ASCII markers, but check
    // byte boundaries defensively before slicing.
    let start = idx.checked_add(marker.len())?;
    let tail = line.get(start..)?.trim_start();
    let quoted = tail.strip_prefix('"')?;
    let (id, _) = quoted.split_once('"')?;
    if repo(id) {
        Some(id.to_owned())
    } else {
        None
    }
}

fn repo_failed_msg(repo_id: Option<&str>) -> String {
    match repo_id {
        Some(id) if repo(id) => sanitize_single_line(
            &format!("Repository \"{id}\" metadata or signature check failed"),
            MAX_SHORT_STR,
        ),
        _ => "Repository metadata or signature check failed".to_owned(),
    }
}

fn is_anchored_stdout_diagnostic(lower: &str) -> bool {
    [
        "error loading repo",
        "failed to download metadata",
        "skipping repositories:",
        "importing openpgp key",
        "importing pgp key",
        "importing gpg key",
        "import openpgp key",
        "import pgp key",
        "import gpg key",
        "automatically importing openpgp key",
        "failed to import openpgp keys",
        "public key import failed",
        "public key for ",
        "repomd.xml ",
        "gpg check failed",
        "gpg verification failed",
        "gpg verification is enabled, but gpg signature",
        "openpgp check ",
        "pgp check failed",
        "signature verification failed",
        "signature check failed",
        "bad gpg signature",
        "bad pgp signature",
        "bad signature",
        "the signature is valid, but the key is not trusted",
        "the repository does not have any openpgp keys configured",
        "warning: skipped openpgp checks",
        "cannot download repomd.xml",
        "cannot download repository metadata",
        "cannot download metadata",
        "cannot prepare internal mirrorlist",
        "cache-only enabled but no cache for repository",
        "no repositories were loaded",
        "there are no enabled repositories",
        "no matches found: no repositories are enabled",
        "no more mirrors",
        "all mirrors were tried",
        "ssl certificate ",
        "certificate verify failed",
        "peer certificate ",
        "repository is unavailable",
        "repository unavailable",
        "failed to download ",
        "is this ok [y/n]",
        "is this ok?",
        "operation aborted by the user",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

/// Classify any repository, metadata, signature, TLS, or key-prompt failure in
/// `dnf5` output.
///
/// Stderr is scanned in full. Successful freeform output is not scanned;
/// other stdout is scanned for anchored diagnostics, except tab-delimited rows.
#[derive(Clone, Copy)]
pub enum StdoutMode { Structured, TabDelimited, Freeform }
pub fn detect_repo_failure(
    stdout: &[u8],
    stderr: &[u8],
    is_upgrade_assumeno: bool,
    mode: StdoutMode,
    succeeded: bool,
) -> Option<String> {
    let check_stdout = !matches!(mode, StdoutMode::Freeform) || !succeeded;
    let stdout_slice = if check_stdout { stdout } else { b"" };

    let streams: [(bool, &[u8]); 2] = [(true, stderr), (false, stdout_slice)];
    for (is_stderr, stream) in streams {
        if stream.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(stream);
        for line in text.lines() {
            if !is_stderr && matches!(mode, StdoutMode::TabDelimited) && line.contains('\t') {
                continue;
            }
            let lower = line.trim_start().to_ascii_lowercase();
            // Structured stdout may contain arbitrary package names, summaries,
            // URLs, or licenses. Only real anchored dnf5/librepo diagnostics are
            // meaningful there, while valid table rows are excluded.
            if !is_stderr && !is_anchored_stdout_diagnostic(&lower) {
                continue;
            }

            // 1. Repository key import prompt / refusal / untrusted key.
            let has_key_noun = lower.contains("openpgp key")
                || lower.contains("pgp key")
                || lower.contains("gpg key")
                || lower.contains("public key");
            let has_key_failure = lower.contains("refus")
                || lower.contains("declin")
                || lower.contains("untrusted")
                || lower.contains("not trusted")
                || lower.contains("expired")
                || lower.contains("failed");
            if lower.contains("importing openpgp key")
                || lower.contains("importing pgp key")
                || lower.contains("importing gpg key")
                || lower.contains("import openpgp key")
                || lower.contains("import pgp key")
                || lower.contains("import gpg key")
                || lower.contains("automatically importing openpgp key")
                || lower.contains("failed to import openpgp key")
                || lower.contains("public key import failed")
                || lower.contains("import the key")
                || lower.contains("importing key")
                || lower.contains("key import")
                || lower.contains("import key")
                || lower.contains("key is not trusted")
                || lower.contains("does not have any openpgp keys")
                || lower.contains("skipped openpgp checks")
                || (has_key_noun && has_key_failure)
                || lower.contains("is this ok [y/n]")
                || lower.contains("is this ok?")
                || (!is_upgrade_assumeno && lower.contains("operation aborted by the user"))
            {
                return Some("Repository key import refused".to_owned());
            }

            // 2. Metadata download / repo loading / skipped repository.
            if lower.contains("failed to download metadata") {
                let id = extract_quoted_repo_id(line, "for repository");
                return Some(repo_failed_msg(id.as_deref()));
            }
            if lower.contains("error loading repo") {
                let id = extract_quoted_repo_id(line, "error loading repo");
                return Some(repo_failed_msg(id.as_deref()));
            }
            if lower.contains("cache-only enabled but no cache for repository") {
                let id = extract_quoted_repo_id(line, "for repository");
                return Some(repo_failed_msg(id.as_deref()));
            }
            if let Some(idx) = lower.find("skipping repositories:") {
                let list = idx
                    .checked_add("skipping repositories:".len())
                    .and_then(|start| line.get(start..))
                    .unwrap_or("");
                let first = list
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .find(|t| !t.is_empty() && repo(t));
                return Some(repo_failed_msg(first));
            }
            if lower.contains("no repositories were loaded")
                || lower.contains("there are no enabled repositories")
                || lower.contains("no matches found: no repositories are enabled")
                || lower.contains("cannot download repomd.xml")
                || lower.contains("cannot prepare internal mirrorlist")
                || lower.contains("cannot download repository metadata")
                || lower.contains("no more mirrors")
                || lower.contains("all mirrors were tried")
                || lower.contains("cannot download metadata")
            {
                let id = extract_quoted_repo_id(line, "for repository");
                return Some(repo_failed_msg(id.as_deref()));
            }

            // 3. Signature / GPG / TLS verification failures.
            if (lower.contains("repomd.xml")
                && (lower.contains("signature")
                    || lower.contains("gpg")
                    || lower.contains("openpgp")
                    || lower.contains("pgp")
                    || lower.contains("cannot download")
                    || lower.contains("verif")
                    || lower.contains("bad")
                    || lower.contains("invalid")
                    || lower.contains("failed")))
                || lower.contains("gpg check failed")
                || lower.contains("openpgp check")
                || lower.contains("pgp check failed")
                || lower.contains("signature verification failed")
                || lower.contains("bad gpg signature")
                || lower.contains("bad pgp signature")
                || lower.contains("bad signature")
                || lower.contains("gpg verification failed")
                || lower.contains("gpg verification is enabled, but gpg signature")
                || lower.contains("signature check failed")
                || lower.contains("repository is unavailable")
                || lower.contains("repository unavailable")
                || (is_stderr
                    && ((lower.contains("signature") || lower.contains("gpg"))
                        && (lower.contains("error")
                            || lower.contains("failed")
                            || lower.contains("invalid")
                            || lower.contains("bad"))))
                || (is_stderr
                    && ((lower.contains("repo") || lower.contains("repository"))
                        && (lower.contains("unavailable")
                            || lower.contains("failed")
                            || lower.contains("skipped"))))
                || (lower.contains("public key")
                    && (lower.contains("not installed")
                        || lower.contains("not found")
                        || lower.contains("failed")))
                || lower.contains("ssl certificate")
                || lower.contains("certificate verify failed")
                || lower.contains("peer certificate")
            {
                let id = extract_quoted_repo_id(line, "for repository")
                    .or_else(|| extract_quoted_repo_id(line, "repository"));
                return Some(repo_failed_msg(id.as_deref()));
            }
        }
    }
    None
}

fn map_runner_error(err: CoreError) -> ListError {
    match err {
        CoreError::OutputLimit => ListError::OutputLimit,
        CoreError::Timeout => ListError::Timeout,
        CoreError::Unauthorized => ListError::Unauthorized,
        _ => ListError::ResolveFailed("Unable to resolve updates safely"),
    }
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, ListError> {
    let now = Instant::now();
    deadline
        .checked_duration_since(now)
        .filter(|d| !d.is_zero())
        .ok_or(ListError::Timeout)
}

fn scan_gate_with_deadline(runner: &dyn Runner, deadline: Instant) -> Result<(), ListError> {
    let budget = remaining_timeout(deadline)?.min(SCAN_MAX_TIMEOUT);
    let output = runner
        .run(core::SCAN, &[], None, budget)
        .map_err(map_runner_error)?;
    if output.status.signal().is_some() {
        return Err(ListError::ResolveFailed("Unable to resolve updates safely"));
    }
    match output.status.code() {
        Some(0) | Some(1) => Ok(()),
        _ => Err(ListError::ResolveFailed("Unable to resolve updates safely")),
    }
}

fn refresh_metadata(runner: &dyn Runner, deadline: Instant) -> Result<(), ListError> {
    let budget = remaining_timeout(deadline)?;
    let argv = readonly_refresh_args();
    let out = runner
        .run(core::DNF5, &argv, None, budget)
        .map_err(map_runner_error)?;
    let succeeded = out.status.success();
    if let Some(reason) = detect_repo_failure(&out.stdout, &out.stderr, false, StdoutMode::Structured, succeeded) {
        return Err(ListError::RepoFailed(reason));
    }
    if !crate::metadata_refresh_ok(&out) {
        return Err(ListError::RepoFailed(
            "Repository metadata refresh failed".to_owned(),
        ));
    }
    Ok(())
}

pub fn readonly_refresh_args() -> Vec<String> {
    dnf_readonly(&["makecache", "--refresh"])
}

pub fn readonly_repo_list_args() -> Vec<String> {
    dnf_readonly_cached(&["repo", "list", "--enabled"])
}

pub fn repo_list_has_required_repo(stdout: &[u8]) -> Result<bool, ListError> {
    let text = std::str::from_utf8(stdout)
        .map_err(|_| ListError::RepoFailed("Invalid repository list".to_owned()))?;
    if text.chars().any(|c| (c.is_control() && c != '\n' && c != '\r') || is_bidi_or_separator(c)) {
        return Err(ListError::RepoFailed("Invalid repository list".to_owned()));
    }
    let mut header_seen = false;
    for line in text.lines() {
        if !header_seen {
            let lower = line.to_ascii_lowercase();
            let mut columns = lower.split_ascii_whitespace();
            header_seen = columns.next() == Some("repo") && columns.next() == Some("id")
                && columns.next() == Some("repo") && columns.next() == Some("name");
        } else if !line.starts_with(char::is_whitespace)
            && line.split_ascii_whitespace().next() == Some("avalonos") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Verify the exact required enabled repository against the pinned metadata cache.
pub fn verify_required_repo(runner: &dyn Runner, timeout: Duration) -> Result<(), ListError> {
    let out = runner.run(core::DNF5, &readonly_repo_list_args(), None, timeout)
        .map_err(map_runner_error)?;
    if let Some(reason) = detect_repo_failure(&out.stdout, &out.stderr, false, StdoutMode::Structured, out.status.success()) {
        return Err(ListError::RepoFailed(reason));
    }
    if !out.status.success() {
        return Err(ListError::RepoFailed("Required repository query failed".to_owned()));
    }
    if !repo_list_has_required_repo(&out.stdout)? {
        return Err(ListError::RepoFailed("required repository \"avalonos\" is disabled or missing".to_owned()));
    }
    Ok(())
}

fn run_dnf_structured(
    runner: &dyn Runner,
    argv: &[String],
    allow_exit_1: bool,
    deadline: Instant,
) -> Result<(String, Option<i32>), ListError> {
    let budget = remaining_timeout(deadline)?;
    let out = runner
        .run(core::DNF5, argv, None, budget)
        .map_err(map_runner_error)?;
    let succeeded = out.status.success();
    if let Some(reason) = detect_repo_failure(
        &out.stdout,
        &out.stderr,
        allow_exit_1,
        if argv.iter().any(|arg| arg == "repoquery") { StdoutMode::TabDelimited } else { StdoutMode::Structured },
        succeeded,
    ) {
        return Err(ListError::RepoFailed(reason));
    }
    let exit_code = out.status.code();
    if !succeeded && !(allow_exit_1 && exit_code == Some(1)) {
        return Err(ListError::RepoFailed(
            "Unable to query repositories; metadata or signature check failed".to_owned(),
        ));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| ListError::ResolveFailed("Invalid command output"))?;
    Ok((text, exit_code))
}

// RPM epoch/version/release comparison (same semantics as updateall.rs and dnf5daemon.rs).
fn rpmvercmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' {
            j += 1;
        }
        if a.get(i) == Some(&b'~') || b.get(j) == Some(&b'~') {
            if a.get(i) != Some(&b'~') {
                return Ordering::Greater;
            }
            if b.get(j) != Some(&b'~') {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if a.get(i) == Some(&b'^') || b.get(j) == Some(&b'^') {
            if i == a.len() {
                return Ordering::Less;
            }
            if j == b.len() {
                return Ordering::Greater;
            }
            if a[i] != b'^' {
                return Ordering::Greater;
            }
            if b[j] != b'^' {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if i == a.len() || j == b.len() {
            return (a.len().saturating_sub(i)).cmp(&(b.len().saturating_sub(j)));
        }
        let numeric = a[i].is_ascii_digit();
        let (start_i, start_j) = (i, j);
        while i < a.len()
            && if numeric {
                a[i].is_ascii_digit()
            } else {
                a[i].is_ascii_alphabetic()
            }
        {
            i += 1;
        }
        while j < b.len()
            && if numeric {
                b[j].is_ascii_digit()
            } else {
                b[j].is_ascii_alphabetic()
            }
        {
            j += 1;
        }
        if j == start_j {
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let (mut x, mut y) = (&a[start_i..i], &b[start_j..j]);
        if numeric {
            while x.first() == Some(&b'0') {
                x = &x[1..];
            }
            while y.first() == Some(&b'0') {
                y = &y[1..];
            }
            let cmp = x.len().cmp(&y.len());
            if cmp != Ordering::Equal {
                return cmp;
            }
        }
        let cmp = x.cmp(y);
        if cmp != Ordering::Equal {
            return cmp;
        }
    }
}

pub fn evrcmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn parts(s: &str) -> (&str, &str, &str) {
        let (epoch, vr) = s.split_once(':').unwrap_or(("0", s));
        let (version, release) = vr.rsplit_once('-').unwrap_or((vr, ""));
        (epoch, version, release)
    }
    let (ae, av, ar) = parts(a);
    let (be, bv, br) = parts(b);
    rpmvercmp(ae, be)
        .then_with(|| rpmvercmp(av, bv))
        .then_with(|| rpmvercmp(ar, br))
}

pub fn normalized_evr(evr: &str) -> (&str, &str) {
    evr.split_once(':').unwrap_or(("0", evr))
}

pub fn solver_row_evr(row: &Rpm) -> Option<&str> {
    row.nevra
        .strip_prefix(&row.name)
        .and_then(|s| s.strip_prefix('-'))
        .and_then(|s| s.strip_suffix(&row.arch))
        .and_then(|s| s.strip_suffix('.'))
        .filter(|evr| !evr.is_empty())
}

/// Returns `Ok(true)` when a solver `install` row is an installonly upgrade
/// (e.g. `kernel-core`) whose `(name, arch)` is installed AND present in
/// `repoquery --upgrades` with matching normalized EVR and repository.
/// Returns `Ok(false)` for non-install rows or brand-new dependencies.
/// Returns `Err(...)` if `(name, arch)` is in both `installed` and `upgrades`
/// but the solver EVR or repository does not match.
pub fn classify_installonly_upgrade(
    row: &Rpm,
    installed: &BTreeMap<(String, String), String>,
    upgrades: &BTreeMap<(String, String), UpgradeRow>,
) -> Result<bool, &'static str> {
    if row.action != "install" {
        return Ok(false);
    }
    let key = (row.name.clone(), row.arch.clone());
    if !installed.contains_key(&key) {
        return Ok(false);
    }
    let Some(up) = upgrades.get(&key) else {
        return Ok(false);
    };
    let solver_evr = solver_row_evr(row).ok_or("Invalid solver package")?;
    if normalized_evr(solver_evr) != normalized_evr(&up.evr) || row.repo != up.repo {
        return Err("Solver candidate mismatch");
    }
    Ok(true)
}

fn parse_u64_strict(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

pub fn parse_installed(text: &str) -> Result<BTreeMap<(String, String), String>, &'static str> {
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err("invalid control character in installed output");
    }
    let mut map: BTreeMap<(String, String), String> = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').map(str::trim).collect();
        if fields.len() != 3 || fields.iter().any(|f| f.is_empty()) {
            return Err("malformed installed row");
        }
        let (name, arch, evr) = (fields[0], fields[1], fields[2]);
        if !valid_pkg_name(name) || !valid_arch(arch) || !valid_evr(evr) {
            return Err("invalid installed package fields");
        }
        let key = (name.to_owned(), arch.to_owned());
        let replace = match map.get(&key) {
            Some(old) => evrcmp(evr, old).is_gt(),
            None => true,
        };
        if replace {
            map.insert(key, evr.to_owned());
        }
    }
    Ok(map)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeRow {
    pub evr: String,
    pub repo: String,
    pub download_size: u64,
    pub summary: String,
}

pub fn parse_upgrades_enriched(
    text: &str,
) -> Result<BTreeMap<(String, String), UpgradeRow>, &'static str> {
    if text.contains('\0') {
        return Err("NUL byte in upgrades output");
    }
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.splitn(6, '\t').collect();
        if fields.len() != 6 {
            return Err("malformed upgrades row");
        }
        let name = fields[0].trim();
        let arch = fields[1].trim();
        let evr = fields[2].trim();
        let repoid = fields[3].trim();
        let size_str = fields[4].trim();
        let raw_summary = fields[5];
        if !valid_pkg_name(name)
            || !valid_arch(arch)
            || !valid_evr(evr)
            || !repo(repoid)
            || repoid.len() > MAX_SHORT_STR
        {
            return Err("invalid upgrades fields");
        }
        let download_size = parse_u64_strict(size_str).ok_or("invalid download size")?;
        let summary = sanitize_single_line(raw_summary, MAX_SHORT_STR);
        let key = (name.to_owned(), arch.to_owned());
        if map.contains_key(&key) {
            return Err("duplicate upgrade row");
        }
        map.insert(
            key,
            UpgradeRow {
                evr: evr.to_owned(),
                repo: repoid.to_owned(),
                download_size,
                summary,
            },
        );
    }
    Ok(map)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHeaderRow {
    pub name: String,
    pub arch: String,
    pub evr: String,
    pub repo: String,
    pub download_size: u64,
    pub install_size: u64,
    pub url: String,
    pub license: String,
    pub summary: String,
}

pub fn parse_package_info_header(
    text: &str,
    expected_name: &str,
    expected_arch: &str,
) -> Result<Option<PackageHeaderRow>, &'static str> {
    if text.contains('\0') {
        return Err("NUL byte in package info output");
    }
    let mut matched: Option<PackageHeaderRow> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.splitn(9, '\t').collect();
        if fields.len() != 9 {
            return Err("malformed package info header");
        }
        let name = fields[0].trim();
        let arch = fields[1].trim();
        let evr = fields[2].trim();
        let repoid = fields[3].trim();
        let dl_str = fields[4].trim();
        let inst_str = fields[5].trim();
        if !valid_pkg_name(name)
            || !valid_arch(arch)
            || !valid_evr(evr)
            || !repo(repoid)
            || repoid.len() > MAX_SHORT_STR
        {
            return Err("invalid package info fields");
        }
        let download_size = parse_u64_strict(dl_str).ok_or("invalid download size")?;
        let install_size = parse_u64_strict(inst_str).ok_or("invalid install size")?;
        if name != expected_name || arch != expected_arch {
            continue;
        }
        if matched.is_some() {
            return Err("duplicate package info row");
        }
        matched = Some(PackageHeaderRow {
            name: name.to_owned(),
            arch: arch.to_owned(),
            evr: evr.to_owned(),
            repo: repoid.to_owned(),
            download_size,
            install_size,
            url: sanitize_single_line(fields[6], MAX_SHORT_STR),
            license: sanitize_single_line(fields[7], MAX_SHORT_STR),
            summary: sanitize_single_line(fields[8], MAX_SHORT_STR),
        });
    }
    Ok(matched)
}

#[derive(Deserialize)]
struct RawAdvisory {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Title")]
    title: String,
    #[serde(rename = "Severity")]
    severity: String,
    #[serde(rename = "Type")]
    kind: String,
    collections: RawCollections,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawCollections {
    Single(RawCollection),
    Many(Vec<RawCollection>),
}

#[derive(Deserialize)]
struct RawCollection {
    #[serde(default)]
    packages: Vec<String>,
}

/// Split an RPM NEVRA (`name-[epoch:]version-release.arch`) into `(name, arch)`.
pub fn parse_nevra_name_arch(nevra: &str) -> Option<(&str, &str)> {
    if nevra.is_empty()
        || nevra.len() > MAX_SHORT_STR
        || nevra.chars().any(is_forbidden_single_line)
    {
        return None;
    }
    let (nevr, arch) = nevra.rsplit_once('.')?;
    let (nev, release) = nevr.rsplit_once('-')?;
    let (name, ev) = nev.rsplit_once('-')?;
    if !valid_pkg_name(name)
        || !valid_arch(arch)
        || ev.is_empty()
        || release.is_empty()
        || !valid_evr(&format!("{ev}-{release}"))
    {
        return None;
    }
    Some((name, arch))
}

/// Split a raw advisory package NEVRA (`name-[epoch:]version-release.arch`)
/// using RPM's 255-byte name bound and permitting `src`/`nosrc` before filtering
/// so unrelated long feature subpackages or source RPMs in multi-package
/// advisories do not reject the entire advisory list.
fn parse_advisory_nevra_name_arch(nevra: &str) -> Option<(&str, &str)> {
    if nevra.is_empty()
        || nevra.len() > MAX_ADVISORY_NEVRA_BYTES
        || nevra.chars().any(is_forbidden_single_line)
    {
        return None;
    }
    let (nevr, arch) = nevra.rsplit_once('.')?;
    let (nev, release) = nevr.rsplit_once('-')?;
    let (name, ev) = nev.rsplit_once('-')?;
    if !valid_rpm_name_bounded(name, MAX_RPM_NAME_BYTES)
        || !valid_advisory_arch(arch)
        || ev.is_empty()
        || release.is_empty()
        || !valid_evr(&format!("{ev}-{release}"))
    {
        return None;
    }
    Some((name, arch))
}

fn normalize_severity(raw: &str) -> String {
    let trimmed = sanitize_single_line(raw, MAX_SHORT_STR);
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut chars = lower.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::with_capacity(lower.len());
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

fn advisory_priority(a: &Advisory) -> (u8, u8) {
    let type_rank = match a.r#type.as_str() {
        "security" => 0,
        "bugfix" => 1,
        "enhancement" => 2,
        "newpackage" => 3,
        _ => 4,
    };
    let sev_rank = match a.severity.to_ascii_lowercase().as_str() {
        "critical" => 0,
        "important" => 1,
        "moderate" => 2,
        "low" => 3,
        _ => 4,
    };
    (type_rank, sev_rank)
}

/// Parse `dnf5 advisory info --updates --json` output into a per-`(name, arch)` map.
/// If `wanted` is `Some`, only packages in `wanted` are retained in memory.
pub fn parse_advisories_json(
    text: &str,
    wanted: Option<&BTreeSet<(String, String)>>,
) -> Result<BTreeMap<(String, String), Vec<Advisory>>, &'static str> {
    if text.contains('\0') {
        return Err("NUL byte in advisory JSON");
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty advisory JSON");
    }
    let raw_list: Vec<RawAdvisory> =
        serde_json::from_str(trimmed).map_err(|_| "malformed advisory JSON")?;
    if raw_list.len() > MAX_RAW_ADVISORIES {
        return Err("too many advisory records");
    }

    let mut out: BTreeMap<(String, String), Vec<Advisory>> = BTreeMap::new();
    for raw in raw_list {
        let advisory_id = sanitize_single_line(&raw.name, MAX_SHORT_STR);
        if advisory_id.is_empty() {
            return Err("empty advisory id");
        }
        let kind = sanitize_single_line(&raw.kind, MAX_SHORT_STR).to_ascii_lowercase();
        if kind.is_empty() {
            return Err("empty advisory type");
        }
        let severity = normalize_severity(&raw.severity);
        let title = sanitize_single_line(&raw.title, MAX_SHORT_STR);
        let advisory = Advisory {
            advisory_id,
            r#type: kind,
            severity,
            title,
        };

        let collections = match raw.collections {
            RawCollections::Single(c) => vec![c],
            RawCollections::Many(v) => v,
        };
        for col in collections {
            for nevra in col.packages {
                let (name, arch) = parse_advisory_nevra_name_arch(&nevra)
                    .ok_or("malformed advisory package nevra")?;
                if arch.eq_ignore_ascii_case("src") || arch.eq_ignore_ascii_case("nosrc") {
                    continue;
                }
                if !valid_pkg_name(name) || !valid_arch(arch) {
                    continue;
                }
                let key = (name.to_owned(), arch.to_owned());
                if let Some(filter) = wanted {
                    if !filter.contains(&key) {
                        continue;
                    }
                }
                let list = out.entry(key).or_default();
                if !list.iter().any(|a| a.advisory_id == advisory.advisory_id) {
                    list.push(advisory.clone());
                }
            }
        }
    }

    for list in out.values_mut() {
        list.sort_by(|a, b| {
            advisory_priority(a)
                .cmp(&advisory_priority(b))
                .then_with(|| a.advisory_id.cmp(&b.advisory_id))
        });
        list.truncate(MAX_ADVISORIES);
    }
    Ok(out)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Convert UTC civil date `(year, month, day, hour, min, sec)` to Unix timestamp (`i64`)
/// using checked integer arithmetic (Howard Hinnant's civil-from-days inverse).
fn utc_to_unix_timestamp(
    year: i64,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
) -> Option<i64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let sec_clamped = i64::from(sec.min(59));
    let y = if month <= 2 { year.checked_sub(1)? } else { year };
    let era = y.div_euclid(400);
    let yoe = y.checked_sub(era.checked_mul(400)?)?; // [0, 399]
    let m = i64::from(month);
    let mp = if m > 2 {
        m.checked_sub(3)?
    } else {
        m.checked_add(9)?
    };
    let doy = (153i64.checked_mul(mp)?.checked_add(2)? / 5)
        .checked_add(i64::from(day))?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour).checked_mul(3600)?)?
        .checked_add(i64::from(min).checked_mul(60)?)?
        .checked_add(sec_clamped)
}

fn parse_month(m: &str) -> Option<u8> {
    match m {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn is_weekday(w: &str) -> bool {
    matches!(w, "Sun" | "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat")
}

fn next_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(|c: char| c == ' ' || c == '\t') {
        Some(idx) => Some((&trimmed[..idx], &trimmed[idx..])),
        None => Some((trimmed, "")),
    }
}

fn parse_hms(s: &str) -> Option<(u8, u8, u8)> {
    let mut parts = s.split(':');
    let h = parts.next()?;
    let m = parts.next()?;
    let sec = parts.next()?;
    if parts.next().is_some() || h.len() != 2 || m.len() != 2 || sec.len() != 2 {
        return None;
    }
    if !h.bytes().all(|b| b.is_ascii_digit())
        || !m.bytes().all(|b| b.is_ascii_digit())
        || !sec.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((h.parse().ok()?, m.parse().ok()?, sec.parse().ok()?))
}

/// Parse a dnf5 changelog entry header line:
/// `* Fri Dec 04 12:00:00 2026 Jan Macku <jamacku@redhat.com> - 8.18.0-16`
/// Also accepts the 4-token RPM date form without `HH:MM:SS` (`* Fri Dec 04 2026 ...`).
fn parse_changelog_header(line: &str) -> Option<(i64, String)> {
    let rest = line.strip_prefix("* ")?;
    let (wday, rest) = next_token(rest)?;
    if !is_weekday(wday) {
        return None;
    }
    let (mon_str, rest) = next_token(rest)?;
    let month = parse_month(mon_str)?;
    let (day_str, rest) = next_token(rest)?;
    if day_str.is_empty() || day_str.len() > 2 || !day_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let day: u8 = day_str.parse().ok()?;
    let (fourth, rest) = next_token(rest)?;

    let (year_str, after_year, hour, min, sec) = if let Some((h, m, s)) = parse_hms(fourth) {
        let (y, r) = next_token(rest)?;
        (y, r, h, m, s)
    } else {
        (fourth, rest, 12u8, 0u8, 0u8)
    };

    if year_str.len() != 4 || !year_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = year_str.parse().ok()?;
    let timestamp = utc_to_unix_timestamp(year, month, day, hour, min, sec)?;
    let author = sanitize_single_line(after_year, MAX_SHORT_STR);
    Some((timestamp, author))
}

fn insert_bounded_changelog(entries: &mut Vec<ChangelogEntry>, entry: ChangelogEntry) {
    // Keep entries sorted descending by timestamp; preserve arrival order for ties.
    let pos = entries
        .iter()
        .position(|e| entry.timestamp > e.timestamp)
        .unwrap_or(entries.len());
    if pos < MAX_CHANGELOG_ENTRIES {
        entries.insert(pos, entry);
        entries.truncate(MAX_CHANGELOG_ENTRIES);
    }
}

/// Strictly parse `dnf5 repoquery --changelogs` output into at most 20
/// newest-first `ChangelogEntry` items with bounded memory.
pub fn parse_changelogs(
    text: &str,
    expected_name: &str,
    expected_arch: &str,
) -> Result<Vec<ChangelogEntry>, &'static str> {
    if text.contains('\0') {
        return Err("NUL byte in changelog output");
    }
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut entries: Vec<ChangelogEntry> = Vec::with_capacity(MAX_CHANGELOG_ENTRIES);
    let mut saw_header = false;
    let mut current: Option<(i64, String, String)> = None;

    let flush = |entries: &mut Vec<ChangelogEntry>, cur: &mut Option<(i64, String, String)>| {
        if let Some((timestamp, author, body)) = cur.take() {
            let text = sanitize_multiline(&body, MAX_LONG_STR);
            insert_bounded_changelog(
                entries,
                ChangelogEntry {
                    timestamp,
                    author,
                    text,
                },
            );
        }
    };

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(pkg) = line.strip_prefix("Changelogs for ") {
            let pkg = pkg.trim();
            if !saw_header {
                if parse_nevra_name_arch(pkg) != Some((expected_name, expected_arch)) {
                    return Err("unexpected changelog package header");
                }
                saw_header = true;
                continue;
            }
            if parse_nevra_name_arch(pkg).is_some() {
                return Err("multiple changelog blocks");
            }
        }
        if !saw_header {
            if line.trim().is_empty() {
                continue;
            }
            return Err("missing changelog header");
        }
        if let Some((ts, author)) = parse_changelog_header(line) {
            flush(&mut entries, &mut current);
            current = Some((ts, author, String::new()));
            continue;
        }
        if let Some((_, _, ref mut body)) = current {
            // Bound buffered text per entry during parsing (MEM-related).
            if body.len() <= MAX_LONG_STR.saturating_mul(2) {
                if !body.is_empty() {
                    body.push('\n');
                }
                body.push_str(line);
            }
        } else if !line.trim().is_empty() {
            return Err("unexpected content before first changelog entry");
        }
    }

    flush(&mut entries, &mut current);
    Ok(entries)
}

fn finish_pending_list(
    mut packages: Vec<PendingPackage>,
    advisory_error: String,
) -> Result<PendingList, ListError> {
    if packages.len() > MAX_PACKAGES {
        return Err(ListError::ResolveFailed("Too many pending packages"));
    }
    packages.sort_by(|a, b| (&a.name, &a.arch).cmp(&(&b.name, &b.arch)));
    let mut seen = BTreeSet::new();
    for p in &packages {
        if !valid_pkg_name(&p.name)
            || !valid_arch(&p.arch)
            || p.installed_evr.is_empty()
            || p.available_evr.is_empty()
            || p.repo.is_empty()
            || p.action != "upgrade"
            || p.advisories.len() > MAX_ADVISORIES
            || !seen.insert((p.name.as_str(), p.arch.as_str()))
        {
            return Err(ListError::ResolveFailed("Invalid update list"));
        }
    }
    Ok(PendingList {
        count: packages.len(),
        packages,
        advisory_error: sanitize_single_line(&advisory_error, MAX_SHORT_STR),
    })
}

fn fetch_advisories(
    runner: &dyn Runner,
    contains_pkg: Option<&str>,
    wanted: Option<&BTreeSet<(String, String)>>,
    deadline: Instant,
) -> Result<Result<BTreeMap<(String, String), Vec<Advisory>>, String>, ListError> {
    let budget = remaining_timeout(deadline)?;
    let contains_arg = contains_pkg.map(|pkg| format!("--contains-pkgs={pkg}"));
    let mut tail: Vec<&str> = vec!["advisory", "info", "--updates"];
    if let Some(ref arg) = contains_arg {
        tail.push(arg.as_str());
    }
    tail.push("--json");
    let argv = dnf_readonly_cached(&tail);

    let out = match runner.run(core::DNF5, &argv, None, budget) {
        Ok(o) => o,
        Err(CoreError::OutputLimit) => {
            return Ok(Err("advisory data unavailable: output limit exceeded".to_owned()))
        }
        Err(CoreError::Timeout) => {
            return Ok(Err("advisory data unavailable: timed out".to_owned()))
        }
        Err(_) => return Ok(Err("advisory data unavailable".to_owned())),
    };

    let succeeded = out.status.success();
    if let Some(reason) = detect_repo_failure(&out.stdout, &out.stderr, false, StdoutMode::Freeform, succeeded) {
        return Err(ListError::RepoFailed(reason));
    }
    if !succeeded {
        return Ok(Err(
            "advisory data unavailable: advisory query failed".to_owned()
        ));
    }
    let text = match String::from_utf8(out.stdout) {
        Ok(t) => t,
        Err(_) => {
            return Ok(Err(
                "advisory data unavailable: invalid advisory encoding".to_owned()
            ))
        }
    };
    match parse_advisories_json(&text, wanted) {
        Ok(map) => Ok(Ok(map)),
        Err(_) => Ok(Err(
            "advisory data unavailable: malformed advisory data".to_owned()
        )),
    }
}

/// Resolve enriched pending RPM upgrades (`list-updates`).
pub fn list_pending(runner: &dyn Runner) -> Result<PendingList, ListError> {
    let deadline = Instant::now()
        .checked_add(OPERATION_TIMEOUT)
        .ok_or(ListError::Timeout)?;
    list_pending_with_deadline(runner, deadline)
}

fn list_pending_with_deadline(
    runner: &dyn Runner,
    deadline: Instant,
) -> Result<PendingList, ListError> {
    scan_gate_with_deadline(runner, deadline)?;
    refresh_metadata(runner, deadline)?;
    verify_required_repo(runner, remaining_timeout(deadline)?)?;

    let (table_text, table_rc) =
        run_dnf_structured(runner, &dnf_readonly_cached(&["upgrade", "--"]), true, deadline)?;
    let rpm = parse_rpm(&table_text)
        .map_err(|_| ListError::ResolveFailed("Unable to resolve updates safely"))?;
    if rpm.is_empty() && table_rc != Some(0) {
        return Err(ListError::RepoFailed(
            "Unable to query repositories; metadata or signature check failed".to_owned(),
        ));
    }

    let (installed_text, _) = run_dnf_structured(
        runner,
        &dnf_readonly_cached(&["repoquery", "--installed", INSTALLED_QF]),
        false,
        deadline,
    )?;
    let installed = parse_installed(&installed_text)
        .map_err(|_| ListError::ResolveFailed("Unable to resolve updates safely"))?;

    let (upgrades_text, _) = run_dnf_structured(
        runner,
        &dnf_readonly_cached(&[
            "repoquery",
            "--upgrades",
            "--latest-limit=1",
            UPGRADES_ENRICHED_QF,
        ]),
        false,
        deadline,
    )?;
    let upgrades = parse_upgrades_enriched(&upgrades_text)
        .map_err(|_| ListError::ResolveFailed("Unable to resolve updates safely"))?;

    let mut seen = BTreeSet::new();
    let mut wanted = BTreeSet::new();
    let mut packages = Vec::new();

    for row in &rpm {
        let is_upgrade = row.action == "upgrade";
        let is_installonly = if is_upgrade {
            false
        } else {
            classify_installonly_upgrade(row, &installed, &upgrades)
                .map_err(ListError::ResolveFailed)?
        };
        if !is_upgrade && !is_installonly {
            continue;
        }
        let key = (row.name.clone(), row.arch.clone());
        if !seen.insert(key.clone()) {
            return Err(ListError::ResolveFailed("Duplicate pending package"));
        }
        let installed_evr = installed
            .get(&key)
            .cloned()
            .ok_or(ListError::ResolveFailed("Missing installed package"))?;
        let up = upgrades
            .get(&key)
            .ok_or(ListError::ResolveFailed("Missing upgrade metadata"))?;
        let solver_evr =
            solver_row_evr(row).ok_or(ListError::ResolveFailed("Invalid solver package"))?;
        if normalized_evr(solver_evr) != normalized_evr(&up.evr) || row.repo != up.repo {
            return Err(ListError::ResolveFailed("Solver candidate mismatch"));
        }
        wanted.insert(key);
        packages.push(PendingPackage {
            name: row.name.clone(),
            arch: row.arch.clone(),
            installed_evr,
            available_evr: up.evr.clone(),
            repo: up.repo.clone(),
            action: "upgrade".to_owned(),
            summary: up.summary.clone(),
            download_size: up.download_size,
            advisories: Vec::new(),
        });
        if packages.len() > MAX_PACKAGES {
            return Err(ListError::ResolveFailed("Too many pending packages"));
        }
    }

    if !rpm.is_empty() && packages.is_empty() {
        return Err(ListError::ResolveFailed("Unexpected non-upgrade transaction"));
    }

    let (advisory_map, advisory_error) = match fetch_advisories(runner, None, Some(&wanted), deadline)? {
        Ok(map) => (map, String::new()),
        Err(msg) => (BTreeMap::new(), msg),
    };

    for pkg in &mut packages {
        if let Some(advs) = advisory_map.get(&(pkg.name.clone(), pkg.arch.clone())) {
            pkg.advisories = advs.clone();
        }
    }

    finish_pending_list(packages, advisory_error)
}

#[allow(clippy::too_many_arguments)]
fn fetch_changelog_for(
    runner: &dyn Runner,
    scope_flag: &str,
    arch_flag: &str,
    nevra: &str,
    expected_name: &str,
    expected_arch: &str,
    allow_missing_metadata: bool,
    deadline: Instant,
) -> Result<Vec<ChangelogEntry>, ListError> {
    let budget = remaining_timeout(deadline)?;
    let argv = if scope_flag == "--upgrades" {
        // Freeze primary metadata expiry without cacheonly=metadata so optional
        // changelog metadata (other.xml) can still load or fall back cleanly.
        dnf_readonly(&[
            "--setopt=metadata_expire=never",
            "repoquery",
            "--upgrades",
            "--latest-limit=1",
            arch_flag,
            "--changelogs",
            "--",
            nevra,
        ])
    } else {
        dnf_readonly_cached(&[
            "repoquery",
            "--installed",
            arch_flag,
            "--changelogs",
            "--",
            nevra,
        ])
    };
    let out = runner
        .run(core::DNF5, &argv, None, budget)
        .map_err(map_runner_error)?;
    let succeeded = out.status.success();
    if let Some(reason) = detect_repo_failure(&out.stdout, &out.stderr, false, StdoutMode::Freeform, succeeded) {
        return Err(ListError::RepoFailed(reason));
    }
    if !succeeded {
        if allow_missing_metadata {
            return Ok(Vec::new());
        }
        return Err(ListError::ResolveFailed("Unable to query changelogs"));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|_| ListError::ResolveFailed("Invalid changelog output"))?;
    parse_changelogs(&text, expected_name, expected_arch)
        .map_err(|_| ListError::ResolveFailed("Malformed changelog output"))
}

/// Query detailed package information for a single upgradable `(name, arch)` (`package-info`).
pub fn package_info(
    runner: &dyn Runner,
    req: &PackageInfoRequest,
) -> Result<PackageInfo, ListError> {
    validate_package_info_request(req)?;
    let deadline = Instant::now()
        .checked_add(OPERATION_TIMEOUT)
        .ok_or(ListError::Timeout)?;
    package_info_with_deadline(runner, req, deadline)
}

fn package_info_with_deadline(
    runner: &dyn Runner,
    req: &PackageInfoRequest,
    deadline: Instant,
) -> Result<PackageInfo, ListError> {
    validate_package_info_request(req)?;
    scan_gate_with_deadline(runner, deadline)?;
    refresh_metadata(runner, deadline)?;
    verify_required_repo(runner, remaining_timeout(deadline)?)?;

    let arch_flag = format!("--arch={}", req.arch);
    let (header_text, _) = run_dnf_structured(
        runner,
        &dnf_readonly_cached(&[
            "repoquery",
            "--upgrades",
            "--latest-limit=1",
            &arch_flag,
            PKG_INFO_HEADER_QF,
            "--",
            &req.name,
        ]),
        false,
        deadline,
    )?;
    let header = parse_package_info_header(&header_text, &req.name, &req.arch)
        .map_err(|_| ListError::ResolveFailed("Unable to parse package metadata"))?
        .ok_or_else(|| {
            ListError::NoUpdate(format!("No update available for {}.{}", req.name, req.arch))
        })?;

    let (installed_text, _) = run_dnf_structured(
        runner,
        &dnf_readonly_cached(&[
            "repoquery",
            "--installed",
            &arch_flag,
            INSTALLED_QF,
            "--",
            &req.name,
        ]),
        false,
        deadline,
    )?;
    let installed_map = parse_installed(&installed_text)
        .map_err(|_| ListError::ResolveFailed("Unable to parse installed package"))?;
    let installed_evr = installed_map
        .get(&(req.name.clone(), req.arch.clone()))
        .cloned()
        .ok_or_else(|| {
            ListError::NoUpdate(format!("No update available for {}.{}", req.name, req.arch))
        })?;

    let available_nevra = format!("{}-{}.{}", header.name, header.evr, header.arch);
    let installed_nevra = format!("{}-{}.{}", header.name, installed_evr, header.arch);

    // Description query for the exact available NEVRA against the pinned cache.
    let desc_budget = remaining_timeout(deadline)?;
    let desc_out = runner
        .run(
            core::DNF5,
            &dnf_readonly_cached(&[
                "repoquery",
                "--upgrades",
                "--latest-limit=1",
                &arch_flag,
                PKG_INFO_DESC_QF,
                "--",
                &available_nevra,
            ]),
            None,
            desc_budget,
        )
        .map_err(map_runner_error)?;
    let desc_ok = desc_out.status.success();
    if let Some(reason) = detect_repo_failure(&desc_out.stdout, &desc_out.stderr, false, StdoutMode::Freeform, desc_ok)
    {
        return Err(ListError::RepoFailed(reason));
    }
    if !desc_ok {
        return Err(ListError::RepoFailed(
            "Unable to query repositories; metadata or signature check failed".to_owned(),
        ));
    }
    let desc_raw = String::from_utf8(desc_out.stdout)
        .map_err(|_| ListError::ResolveFailed("Invalid package description"))?;
    if desc_raw.contains('\0') {
        return Err(ListError::ResolveFailed("Invalid package description"));
    }
    let description = sanitize_multiline(&desc_raw, MAX_LONG_STR);

    // Advisories for this package (repo failures are fatal repo-failed; other
    // advisory query/parse failures fail closed as in Dnf5DaemonBackend::package_info).
    let mut wanted = BTreeSet::new();
    wanted.insert((header.name.clone(), header.arch.clone()));
    let advisories = match fetch_advisories(runner, Some(&header.name), Some(&wanted), deadline)? {
        Ok(mut map) => map
            .remove(&(header.name.clone(), header.arch.clone()))
            .unwrap_or_default(),
        Err(_) => return Err(ListError::ResolveFailed("Advisory data unavailable")),
    };

    // Changelogs: prefer available; fall back to installed when available is empty.
    let mut changelog = fetch_changelog_for(
        runner,
        "--upgrades",
        &arch_flag,
        &available_nevra,
        &header.name,
        &header.arch,
        true,
        deadline,
    )?;
    let mut changelog_source = "available";
    if changelog.is_empty() {
        let installed_cl = fetch_changelog_for(
            runner,
            "--installed",
            &arch_flag,
            &installed_nevra,
            &header.name,
            &header.arch,
            false,
            deadline,
        )?;
        if !installed_cl.is_empty() {
            changelog = installed_cl;
            changelog_source = "installed";
        }
    }

    Ok(PackageInfo {
        name: header.name,
        arch: header.arch,
        installed_evr,
        available_evr: header.evr,
        repo: header.repo,
        summary: header.summary,
        description,
        url: header.url,
        license: header.license,
        download_size: header.download_size,
        install_size: header.install_size,
        changelog,
        advisories,
        changelog_source: changelog_source.to_owned(),
    })
}

pub fn is_known_verb(verb: &str) -> bool {
    matches!(verb, "list-updates" | "package-info")
}

fn execute_verb_inner(
    runner: &dyn Runner,
    lock_root: Option<&Path>,
    verb: &str,
    request_bytes: &[u8],
) -> VerbOutcome {
    match verb {
        "list-updates" => match parse_list_request(request_bytes) {
            Ok(_) => {
                let _lock = if let Some(root) = lock_root {
                    match core::HelperLock::acquire(root) {
                        Ok(lock) => Some(lock),
                        Err(_) => {
                            return VerbOutcome::err(
                                "lock-failed",
                                "Unable to acquire lock",
                                core::EXIT_FAIL,
                            );
                        }
                    }
                } else {
                    None
                };
                match list_pending(runner) {
                    Ok(list) => VerbOutcome::ok_bounded(&list),
                    Err(err) => error_to_outcome(err),
                }
            }
            Err(err) => error_to_outcome(err),
        },
        "package-info" => match parse_package_info_request(request_bytes) {
            Ok(req) => {
                let _lock = if let Some(root) = lock_root {
                    match core::HelperLock::acquire(root) {
                        Ok(lock) => Some(lock),
                        Err(_) => {
                            return VerbOutcome::err(
                                "lock-failed",
                                "Unable to acquire lock",
                                core::EXIT_FAIL,
                            );
                        }
                    }
                } else {
                    None
                };
                match package_info(runner, &req) {
                    Ok(info) => VerbOutcome::ok_bounded(&info),
                    Err(err) => error_to_outcome(err),
                }
            }
            Err(err) => error_to_outcome(err),
        },
        _ => VerbOutcome::err("invalid-input", "Unknown verb", core::EXIT_INVALID),
    }
}

/// Top-level helper execution for `sc-update-list` verbs (`list-updates` and
/// `package-info`) holding `HelperLock` under `root`. Used by the binary and
/// lock integration tests.
pub fn execute_verb_locked(
    runner: &dyn Runner,
    root: &Path,
    verb: &str,
    request_bytes: &[u8],
) -> VerbOutcome {
    execute_verb_inner(runner, Some(root), verb, request_bytes)
}

/// Top-level helper execution for `sc-update-list` verbs without filesystem
/// locking. Used by unit tests.
pub fn execute_verb(runner: &dyn Runner, verb: &str, request_bytes: &[u8]) -> VerbOutcome {
    execute_verb_inner(runner, None, verb, request_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{ExitStatus, Output};

    const REAL_UPGRADES: &str = include_str!("../tests/fixtures/dnf5-5.4.9-repoquery-upgrades.txt");
    const REAL_INSTALLED: &str = include_str!("../tests/fixtures/dnf5-5.4.9-repoquery-installed.txt");
    const REAL_ADVISORIES: &str = include_str!("../tests/fixtures/dnf5-5.4.9-advisory-info.json");
    const REAL_INFO_CURL: &str = include_str!("../tests/fixtures/dnf5-5.4.9-repoquery-info-curl.txt");
    const REAL_DESC_CURL: &str = include_str!("../tests/fixtures/dnf5-5.4.9-repoquery-desc-curl.txt");
    const REAL_CL_CURL: &str =
        include_str!("../tests/fixtures/dnf5-5.4.9-repoquery-changelogs-curl.txt");
    const REAL_HOST_CORPUS: &str =
        include_str!("../tests/fixtures/dnf5-5.4.9-host-corpus-keywords.tsv");
    const REAL_INSTALLONLY_TABLE: &str =
        include_str!("../tests/fixtures/dnf5-5.4.9-upgrade-installonly-kernel.txt");

    const SAMPLE_TABLE: &str = "\
Package      Arch   Version          Repository Size
Upgrading:
 curl        x86_64 0:8.18.0-17.fc44 updates    480.1 KiB
 dbus        x86_64 1:1.16.6-1.fc44  updates      7.7 KiB
 dbus-common noarch 1:1.16.6-1.fc44  updates     14.6 KiB
 libdeflate  x86_64 0:1.27-1.fc44    updates     78.0 KiB

Transaction Summary:
 Upgrading: 4 packages
";

    struct FakeRunner {
        calls: RefCell<Vec<(String, Vec<String>)>>,
        timeouts: RefCell<Vec<Duration>>,
        scan_rc: i32,
        makecache_rc: i32,
        makecache_stdout: String,
        makecache_stderr: String,
        repo_list: String,
        repo_list_rc: i32,
        repo_list_stderr: String,
        table: String,
        table_rc: i32,
        table_stderr: String,
        installed: String,
        installed_rc: i32,
        installed_stderr: String,
        upgrades: String,
        upgrades_rc: i32,
        upgrades_stderr: String,
        advisories: String,
        advisories_rc: i32,
        advisories_stderr: String,
        info_header: String,
        info_header_rc: i32,
        info_header_stderr: String,
        desc: String,
        desc_rc: i32,
        desc_stderr: String,
        avail_cl: String,
        avail_cl_rc: i32,
        avail_cl_stderr: String,
        inst_cl: String,
        inst_cl_rc: i32,
        inst_cl_stderr: String,
        force_err: Option<fn() -> CoreError>,
    }

    impl FakeRunner {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                timeouts: RefCell::new(Vec::new()),
                scan_rc: 0,
                makecache_rc: 0,
                makecache_stdout: "Metadata cache created.\n".to_owned(),
                makecache_stderr: String::new(),
                repo_list: "repo id   repo name\navalonos  AvalonOS\nfedora Fedora\n".to_owned(),
                repo_list_rc: 0,
                repo_list_stderr: String::new(),
                table: SAMPLE_TABLE.to_owned(),
                table_rc: 1,
                table_stderr: "Operation aborted by the user.\n".to_owned(),
                installed: REAL_INSTALLED.to_owned(),
                installed_rc: 0,
                installed_stderr: String::new(),
                upgrades: REAL_UPGRADES.to_owned(),
                upgrades_rc: 0,
                upgrades_stderr: String::new(),
                advisories: REAL_ADVISORIES.to_owned(),
                advisories_rc: 0,
                advisories_stderr: String::new(),
                info_header: REAL_INFO_CURL.to_owned(),
                info_header_rc: 0,
                info_header_stderr: String::new(),
                desc: REAL_DESC_CURL.to_owned(),
                desc_rc: 0,
                desc_stderr: String::new(),
                avail_cl: REAL_CL_CURL.to_owned(),
                avail_cl_rc: 0,
                avail_cl_stderr: String::new(),
                inst_cl: REAL_CL_CURL.to_owned(),
                inst_cl_rc: 0,
                inst_cl_stderr: String::new(),
                force_err: None,
            }
        }
    }

    impl Runner for FakeRunner {
        fn run(
            &self,
            prog: &'static str,
            argv: &[String],
            _: Option<&[u8]>,
            timeout: Duration,
        ) -> Result<Output, CoreError> {
            assert!(
                !timeout.is_zero() && timeout <= OPERATION_TIMEOUT,
                "timeout out of operation budget: {timeout:?}"
            );
            self.calls.borrow_mut().push((prog.to_owned(), argv.to_vec()));
            self.timeouts.borrow_mut().push(timeout);
            if prog == core::SCAN {
                return Ok(Output {
                    status: ExitStatus::from_raw(self.scan_rc << 8),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                });
            }
            if let Some(err_fn) = self.force_err {
                return Err(err_fn());
            }
            if prog == core::DNF5 {
                assert!(
                    argv.iter()
                        .any(|a| a == "--setopt=avalonos.skip_if_unavailable=0"),
                    "missing avalonos.skip_if_unavailable=0 in {argv:?}"
                );
                assert!(
                    argv.iter().any(|a| a == "--setopt=sslverify=1"),
                    "missing sslverify=1 in {argv:?}"
                );
                assert!(
                    argv.iter().any(|a| a == "--assumeno"),
                    "missing --assumeno in {argv:?}"
                );
                assert!(
                    !argv.iter().any(|a| a == "-y" || a == "--assumeyes"),
                    "forbidden -y in read-only dnf5 call: {argv:?}"
                );
            }
            let (rc, out, err) = if argv.iter().any(|a| a == "makecache") {
                (
                    self.makecache_rc,
                    &self.makecache_stdout,
                    &self.makecache_stderr,
                )
            } else if argv.iter().any(|a| a == "--enabled") {
                (self.repo_list_rc, &self.repo_list, &self.repo_list_stderr)
            } else if argv.iter().any(|a| a == "upgrade") {
                (self.table_rc, &self.table, &self.table_stderr)
            } else if argv.iter().any(|a| a == "advisory") {
                (self.advisories_rc, &self.advisories, &self.advisories_stderr)
            } else if argv.iter().any(|a| a == "--changelogs") {
                if argv.iter().any(|a| a == "--upgrades") {
                    (self.avail_cl_rc, &self.avail_cl, &self.avail_cl_stderr)
                } else {
                    (self.inst_cl_rc, &self.inst_cl, &self.inst_cl_stderr)
                }
            } else if argv.iter().any(|a| a == PKG_INFO_HEADER_QF) {
                (
                    self.info_header_rc,
                    &self.info_header,
                    &self.info_header_stderr,
                )
            } else if argv.iter().any(|a| a == PKG_INFO_DESC_QF) {
                (self.desc_rc, &self.desc, &self.desc_stderr)
            } else if argv.iter().any(|a| a == UPGRADES_ENRICHED_QF) {
                (self.upgrades_rc, &self.upgrades, &self.upgrades_stderr)
            } else if argv.iter().any(|a| a == INSTALLED_QF) {
                (self.installed_rc, &self.installed, &self.installed_stderr)
            } else {
                panic!("unexpected dnf5 argv in test: {argv:?}");
            };
            Ok(Output {
                status: ExitStatus::from_raw(rc << 8),
                stdout: out.as_bytes().to_vec(),
                stderr: err.as_bytes().to_vec(),
            })
        }
    }

    #[test]
    fn real_dnf5_549_fixtures_parse_strictly() {
        let upgrades = parse_upgrades_enriched(REAL_UPGRADES).unwrap();
        assert_eq!(upgrades.len(), 7);
        let curl = upgrades
            .get(&("curl".into(), "x86_64".into()))
            .unwrap();
        assert_eq!(curl.evr, "8.18.0-17.fc44");
        assert_eq!(curl.repo, "updates");
        assert_eq!(curl.download_size, 247_605);
        assert!(curl.summary.contains("remote servers"));
        let dbus = upgrades
            .get(&("dbus".into(), "x86_64".into()))
            .unwrap();
        assert_eq!(dbus.evr, "1:1.16.6-1.fc44");
        assert_eq!(dbus.download_size, 7733);

        let installed = parse_installed(REAL_INSTALLED).unwrap();
        // Installonly kernel-core keeps newest installed EVR.
        assert_eq!(
            installed.get(&("kernel-core".into(), "x86_64".into())),
            Some(&"7.3.8-200.fc44".to_owned())
        );
        assert_eq!(
            installed.get(&("curl".into(), "x86_64".into())),
            Some(&"8.18.0-16.fc44".to_owned())
        );

        let advs = parse_advisories_json(REAL_ADVISORIES, None).unwrap();
        let curl_advs = advs.get(&("curl".into(), "x86_64".into())).unwrap();
        assert_eq!(curl_advs.len(), 1);
        assert_eq!(curl_advs[0].advisory_id, "FEDORA-2026-3ba6e77d46");
        assert_eq!(curl_advs[0].r#type, "security");
        assert_eq!(curl_advs[0].severity, "Moderate");
        assert_eq!(curl_advs[0].title, "curl-8.18.0-17.fc44");

        let dbus_advs = advs.get(&("dbus".into(), "x86_64".into())).unwrap();
        assert_eq!(dbus_advs[0].severity, "Important");
        assert_eq!(dbus_advs[0].r#type, "security");

        // "None" severity normalizes to empty string.
        let libdeflate_advs = advs.get(&("libdeflate".into(), "x86_64".into())).unwrap();
        assert_eq!(libdeflate_advs[0].r#type, "enhancement");
        assert_eq!(libdeflate_advs[0].severity, "");

        let hdr = parse_package_info_header(REAL_INFO_CURL, "curl", "x86_64")
            .unwrap()
            .unwrap();
        assert_eq!(hdr.download_size, 247_605);
        assert_eq!(hdr.install_size, 491_603);
        assert_eq!(hdr.url, "https://curl.se/");
        assert_eq!(hdr.license, "curl");

        // Fixture has 22 real curl entries -> strictly capped at 20 newest-first.
        let cl = parse_changelogs(REAL_CL_CURL, "curl", "x86_64").unwrap();
        assert_eq!(cl.len(), MAX_CHANGELOG_ENTRIES);
        assert_eq!(cl[0].timestamp, 1_796_385_600);
        assert_eq!(cl[0].author, "Jan Macku <jamacku@redhat.com> - 8.18.0-16");
        assert!(cl[0].text.contains("CVE-2026-92388"));
        assert!(cl.windows(2).all(|w| w[0].timestamp >= w[1].timestamp));
    }

    #[test]
    fn list_updates_enrichment_positive_with_real_fixtures() {
        let runner = FakeRunner::new();
        let outcome = execute_verb(&runner, "list-updates", b"{}");
        assert!(outcome.ok);
        assert_eq!(outcome.code, "ok");
        assert_eq!(outcome.exit, core::EXIT_OK);

        let list: PendingList = serde_json::from_value(outcome.detail).unwrap();
        assert_eq!(list.count, 4);
        assert_eq!(list.packages.len(), 4);
        assert_eq!(list.advisory_error, "");

        let curl = list.packages.iter().find(|p| p.name == "curl").unwrap();
        assert_eq!(curl.installed_evr, "8.18.0-16.fc44");
        assert_eq!(curl.available_evr, "8.18.0-17.fc44");
        assert_eq!(curl.download_size, 247_605);
        assert_eq!(curl.repo, "updates");
        assert_eq!(curl.action, "upgrade");
        assert!(curl.summary.contains("remote servers"));
        assert_eq!(curl.advisories.len(), 1);
        assert_eq!(curl.advisories[0].advisory_id, "FEDORA-2026-3ba6e77d46");
        assert_eq!(curl.advisories[0].severity, "Moderate");

        let dbus = list.packages.iter().find(|p| p.name == "dbus").unwrap();
        assert_eq!(dbus.installed_evr, "1:1.16.4-2.fc44");
        assert_eq!(dbus.available_evr, "1:1.16.6-1.fc44");
        assert_eq!(dbus.advisories[0].severity, "Important");
    }

    #[test]
    fn advisory_failure_keeps_list_ok_and_sets_advisory_error() {
        // Non-zero advisory exit (without repo failure).
        let mut r = FakeRunner::new();
        r.advisories_rc = 1;
        r.advisories.clear();
        let out = execute_verb(&r, "list-updates", b"{}");
        assert!(out.ok);
        let list: PendingList = serde_json::from_value(out.detail).unwrap();
        assert_eq!(list.count, 4);
        assert!(!list.advisory_error.is_empty());
        assert!(list.advisory_error.contains("advisory data unavailable"));
        assert!(list.packages.iter().all(|p| p.advisories.is_empty()));

        // Malformed advisory JSON -> list ok + advisory_error.
        let mut r2 = FakeRunner::new();
        r2.advisories = "{not valid json".to_owned();
        let out2 = execute_verb(&r2, "list-updates", b"{}");
        assert!(out2.ok);
        let list2: PendingList = serde_json::from_value(out2.detail).unwrap();
        assert_eq!(list2.count, 4);
        assert!(list2.advisory_error.contains("advisory data unavailable"));

        // Repo failure DURING advisory query is STILL fatal repo-failed!
        let mut r3 = FakeRunner::new();
        r3.advisories_rc = 1;
        r3.advisories_stderr =
            "Failed to download metadata (baseurl: \"https://example.invalid\") for repository \"avalonos\": repomd.xml GPG signature verification error\n"
                .to_owned();
        let out3 = execute_verb(&r3, "list-updates", b"{}");
        assert!(!out3.ok);
        assert_eq!(out3.code, "repo-failed");
        assert_eq!(out3.exit, core::EXIT_FAIL);
        assert!(out3.detail.as_str().unwrap().contains("avalonos"));
    }

    #[test]
    fn package_names_are_not_diagnostics() {
        for name in include_str!("../tests/fixtures/repo-diagnostic-package-names.txt").lines() {
            for text in [format!(" {name} x86_64 1-1 updates 1 KiB\n"), format!("{name}-1-1.x86_64\tupdates\n")] {
                assert!(detect_repo_failure(text.as_bytes(), b"", false, StdoutMode::TabDelimited, true).is_none(), "{text}");
            }
        }
        for line in ["Error loading repo \"updates\"", "Skipping repositories: fedora", "GPG check FAILED", "Importing OpenPGP key", "Cannot download repomd.xml"] {
            assert!(detect_repo_failure(line.as_bytes(), b"", false, StdoutMode::TabDelimited, true).is_some(), "{line}");
        }
        let line = b"2026-12-13T22:42:16+0000 WARNING Skipping repositories: fedora";
        assert!(detect_repo_failure(b"", line, false, StdoutMode::TabDelimited, true).unwrap().contains("fedora"));
        assert!(detect_repo_failure(b"Transaction Summary:\nGPG check FAILED\n", b"", false, StdoutMode::TabDelimited, true).is_some());
    }

    #[test]
    fn repo_failures_always_return_repo_failed_and_never_false_zero() {
        let failure_cases = [
            (
                "Error loading repo \"avalonos\" (skipping due to \"skip_if_unavailable=true\"):\n",
                Some("avalonos"),
            ),
            (
                "Error loading repo \"fedora\" (skipping due to \"skip_if_unavailable=true\"):\n",
                Some("fedora"),
            ),
            (
                "Failed to download metadata (baseurl: \"https://repo.invalid\") for repository \"updates\": Cannot download repomd.xml\n",
                Some("updates"),
            ),
            (
                "Skipping repositories: rpmfusion-free, updates\n",
                Some("rpmfusion-free"),
            ),
            (
                "Skipping repositories: updates, avalonos\n",
                Some("updates"),
            ),
            ("Importing OpenPGP key 0xDEADBEEF\n", None),
            ("Import GPG key 0x12345678? [y/N]:\n", None),
            ("repomd.xml GPG signature verification failed\n", None),
            ("SSL certificate verify failed for repository \"avalonos\"\n", Some("avalonos")),
            ("Public key for pkg.rpm is not installed\n", None),
        ];

        for (stderr, expected_repo) in failure_cases {
            // Even if stdout says "Nothing to do." and exit code is 0, MUST be repo-failed!
            let mut r = FakeRunner::new();
            r.table = "Nothing to do.\n".to_owned();
            r.table_rc = 0;
            r.table_stderr = stderr.to_owned();
            let out = execute_verb(&r, "list-updates", b"{}");
            assert!(!out.ok, "false ok for {stderr:?}");
            assert_eq!(out.code, "repo-failed", "wrong code for {stderr:?}");
            assert_eq!(out.exit, core::EXIT_FAIL);
            let detail = out.detail.as_str().unwrap();
            assert!(detail.len() <= MAX_SHORT_STR);
            assert!(!detail.chars().any(is_forbidden_single_line));
            if let Some(repo_id) = expected_repo {
                assert!(
                    detail.contains(repo_id),
                    "expected {repo_id} in {detail:?} for {stderr:?}"
                );
            }
        }

        // Empty stdout (no "Nothing to do.") must NEVER produce a zero list.
        let mut empty_stdout = FakeRunner::new();
        empty_stdout.table.clear();
        empty_stdout.table_rc = 0;
        let out = execute_verb(&empty_stdout, "list-updates", b"{}");
        assert!(!out.ok);

        // Exit code 1 with "Nothing to do." must NEVER produce a zero list.
        let mut rc1_nothing = FakeRunner::new();
        rc1_nothing.table = "Nothing to do.\n".to_owned();
        rc1_nothing.table_rc = 1;
        let out = execute_verb(&rc1_nothing, "list-updates", b"{}");
        assert!(!out.ok);
        assert_eq!(out.code, "repo-failed");

        // Genuine "Nothing to do." with rc=0 and clean stderr IS a valid zero list.
        let mut genuine_zero = FakeRunner::new();
        genuine_zero.table = "Nothing to do.\n".to_owned();
        genuine_zero.table_rc = 0;
        genuine_zero.table_stderr.clear();
        genuine_zero.upgrades.clear();
        genuine_zero.advisories = "[]".to_owned();
        let out = execute_verb(&genuine_zero, "list-updates", b"{}");
        assert!(out.ok);
        let list: PendingList = serde_json::from_value(out.detail).unwrap();
        assert_eq!(list.count, 0);
        assert!(list.packages.is_empty());
        assert_eq!(list.advisory_error, "");
    }

    #[test]
    fn package_info_positive_available_and_installed_changelog_fallback() {
        // 1. Available changelog present -> changelog_source = "available".
        let r = FakeRunner::new();
        let out = execute_verb(
            &r,
            "package-info",
            br#"{"name":"curl","arch":"x86_64"}"#,
        );
        assert!(out.ok);
        assert_eq!(out.code, "ok");
        let info: PackageInfo = serde_json::from_value(out.detail).unwrap();
        assert_eq!(info.name, "curl");
        assert_eq!(info.arch, "x86_64");
        assert_eq!(info.installed_evr, "8.18.0-16.fc44");
        assert_eq!(info.available_evr, "8.18.0-17.fc44");
        assert_eq!(info.repo, "updates");
        assert_eq!(info.download_size, 247_605);
        assert_eq!(info.install_size, 491_603);
        assert_eq!(info.url, "https://curl.se/");
        assert_eq!(info.license, "curl");
        assert!(info.description.contains("URL syntax"));
        assert!(info.description.contains('\n'));
        assert_eq!(info.changelog.len(), MAX_CHANGELOG_ENTRIES);
        assert_eq!(info.changelog_source, "available");
        assert_eq!(info.advisories.len(), 1);
        assert_eq!(info.advisories[0].advisory_id, "FEDORA-2026-3ba6e77d46");

        // 2. Available changelog empty -> falls back to installed -> changelog_source = "installed".
        let mut r2 = FakeRunner::new();
        r2.avail_cl.clear();
        let out2 = execute_verb(
            &r2,
            "package-info",
            br#"{"name":"curl","arch":"x86_64"}"#,
        );
        assert!(out2.ok);
        let info2: PackageInfo = serde_json::from_value(out2.detail).unwrap();
        assert_eq!(info2.changelog.len(), MAX_CHANGELOG_ENTRIES);
        assert_eq!(info2.changelog_source, "installed");

        // 3. Both changelogs empty -> changelog = [], changelog_source = "available".
        let mut r3 = FakeRunner::new();
        r3.avail_cl.clear();
        r3.inst_cl.clear();
        let out3 = execute_verb(
            &r3,
            "package-info",
            br#"{"name":"curl","arch":"x86_64"}"#,
        );
        assert!(out3.ok);
        let info3: PackageInfo = serde_json::from_value(out3.detail).unwrap();
        assert!(info3.changelog.is_empty());
        assert_eq!(info3.changelog_source, "available");
    }

    #[test]
    fn package_info_no_update_and_repo_failure() {
        let mut r = FakeRunner::new();
        r.info_header.clear();
        let out = execute_verb(
            &r,
            "package-info",
            br#"{"name":"bash","arch":"x86_64"}"#,
        );
        assert!(!out.ok);
        assert_eq!(out.code, "no-update");
        assert_eq!(out.exit, core::EXIT_FAIL);

        // Repo failure on package-info returns repo-failed, never no-update.
        let mut r2 = FakeRunner::new();
        r2.info_header.clear();
        r2.info_header_stderr =
            "Failed to download metadata for repository \"avalonos\": repomd.xml bad signature\n"
                .to_owned();
        let out2 = execute_verb(
            &r2,
            "package-info",
            br#"{"name":"curl","arch":"x86_64"}"#,
        );
        assert!(!out2.ok);
        assert_eq!(out2.code, "repo-failed");
        assert!(out2.detail.as_str().unwrap().contains("avalonos"));
    }

    #[test]
    fn package_info_rejects_invalid_requests_before_running_dnf() {
        let r = FakeRunner::new();
        let long_name = "a".repeat(129);
        let long_arch = "a".repeat(17);
        let cases = [
            br#"{}"#.to_vec(),
            br#"{"name":"curl"}"#.to_vec(),
            br#"{"name":"curl","arch":"x86_64","extra":1}"#.to_vec(),
            br#"{"name":"","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"curl","arch":""}"#.to_vec(),
            br#"{"name":"-curl","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"curl.rpm","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"curl.RPM","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"..","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"curl*","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"/tmp/curl","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"curl\u0000","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"curl\n","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"curl\u202e","arch":"x86_64"}"#.to_vec(),
            br#"{"name":"curl","arch":"x86-64"}"#.to_vec(),
            br#"{"name":"curl","arch":"x86.64"}"#.to_vec(),
            br#"{"name":"curl","arch":"rpm"}"#.to_vec(),
            br#"{"name":"curl","arch":"RPM"}"#.to_vec(),
            br#"{"name":"curl","arch":"Rpm"}"#.to_vec(),
            br#"{"name":"curl","arch":"src"}"#.to_vec(),
            br#"{"name":"curl","arch":"SRC"}"#.to_vec(),
            br#"{"name":"curl","arch":"nosrc"}"#.to_vec(),
            br#"{"name":"curl","arch":"NOSRC"}"#.to_vec(),
            format!(r#"{{"name":"{long_name}","arch":"x86_64"}}"#).into_bytes(),
            format!(r#"{{"name":"curl","arch":"{long_arch}"}}"#).into_bytes(),
            vec![b' '; REQUEST_MAX_BYTES + 1],
        ];
        for raw in cases {
            let out = execute_verb(&r, "package-info", &raw);
            assert!(
                !out.ok && out.code == "invalid-input" && out.exit == core::EXIT_INVALID,
                "accepted invalid request {:?}",
                String::from_utf8_lossy(&raw)
            );
        }
        assert!(r.calls.borrow().is_empty());

        // Unknown verb also fails with invalid-input without running anything.
        let unk = execute_verb(&r, "update-all", b"{}");
        assert!(!unk.ok && unk.code == "invalid-input" && unk.exit == core::EXIT_INVALID);
        assert!(r.calls.borrow().is_empty());
    }

    #[test]
    fn parsers_reject_malformed_and_hostile_inputs() {
        // Upgrades parser negative cases.
        for bad in [
            "curl\tx86_64\t1-1\tupdates\t100\n",                 // 5 cols
            "curl\tx86_64\t1-1\tupdates\tnotnum\tsum\n",         // non-numeric size
            "curl\tx86_64\t1-1\tupdates\t-5\tsum\n",             // negative size
            "-curl\tx86_64\t1-1\tupdates\t100\tsum\n",           // leading dash
            "curl.rpm\tx86_64\t1-1\tupdates\t100\tsum\n",        // .rpm suffix
            "curl\tx86-64\t1-1\tupdates\t100\tsum\n",            // invalid arch
            "curl\trpm\t1-1\tupdates\t100\tsum\n",               // rpm arch
            "curl\tRPM\t1-1\tupdates\t100\tsum\n",               // RPM arch
            "curl\tsrc\t1-1\tupdates\t100\tsum\n",               // src arch
            "curl\tnosrc\t1-1\tupdates\t100\tsum\n",             // nosrc arch
            "curl\tx86_64\t\tupdates\t100\tsum\n",               // empty evr
            "curl\tx86_64\t1-1\t\t100\tsum\n",                   // empty repo
            "curl\tx86_64\t1-1\tupdates\t100\tsum\0bad\n",       // NUL
            "curl\tx86_64\t1-1\tupdates\t100\ts1\ncurl\tx86_64\t2-1\tupdates\t200\ts2\n", // dup
        ] {
            assert!(parse_upgrades_enriched(bad).is_err(), "accepted {bad:?}");
        }

        // Advisory JSON negative cases.
        for bad in [
            "",
            "{}",
            "[{}]",
            r#"[{"Name":"","Title":"t","Severity":"Low","Type":"security","collections":{"packages":["curl-1-1.x86_64"]}}]"#,
            r#"[{"Name":"ADV-1","Title":"t","Severity":"Low","Type":"security","collections":{"packages":["badpkg"]}}]"#,
            r#"[{"Name":"ADV-1","Title":"t","Severity":"Low","Type":"security","collections":123}]"#,
            "[\0]",
        ] {
            assert!(parse_advisories_json(bad, None).is_err(), "accepted {bad:?}");
        }

        // Changelog parser negative cases.
        for bad in [
            "not a header\n* Fri Dec 04 12:00:00 2026 A\n- x\n",
            "Changelogs for other-1-1.x86_64\n* Fri Dec 04 12:00:00 2026 A\n- x\n",
            "Changelogs for curl-minimal-1.0-1.fc44.x86_64\n* Fri Dec 04 12:00:00 2026 A\n- x\n",
            "Changelogs for curl-1.0-1.fc44.i686\n* Fri Dec 04 12:00:00 2026 A\n- x\n",
            "Changelogs for curl-1-1.x86_64\nrandom garbage\n",
            "Changelogs for curl-1-1.x86_64\n* Fri Dec 04 12:00:00 2026 A\n- bad\0nul\n",
            "Changelogs for curl-1-1.x86_64\nChangelogs for curl-2-1.x86_64\n",
        ] {
            assert!(
                parse_changelogs(bad, "curl", "x86_64").is_err(),
                "accepted {bad:?}"
            );
        }

        // Changelog entry body starting with "* " bullet does NOT break parsing.
        let with_bullet = "Changelogs for curl-8.18.0-17.fc44.x86_64\n\
* Fri Dec 04 12:00:00 2026 Jan Macku <jamacku@redhat.com> - 8.18.0-17\n\
- summary line\n\
* bullet item inside changelog body\n";
        let cl = parse_changelogs(with_bullet, "curl", "x86_64").unwrap();
        assert_eq!(cl.len(), 1);
        assert!(cl[0].text.contains("* bullet item inside changelog body"));
    }

    #[test]
    fn bounds_enforced_for_packages_advisories_changelogs_strings_and_reply_size() {
        // 1. >200 packages rejected.
        let mut table = String::from("Upgrading:\n");
        let mut inst = String::new();
        let mut upg = String::new();
        for i in 0..201 {
            table.push_str(&format!(" pkg{i} x86_64 0:2-1 updates 1 KiB\n"));
            inst.push_str(&format!("pkg{i}\tx86_64\t1-1\n"));
            upg.push_str(&format!("pkg{i}\tx86_64\t2-1\tupdates\t1024\tsummary {i}\n"));
        }
        table.push_str("Transaction Summary:\n");
        let mut r = FakeRunner::new();
        r.table = table;
        r.installed = inst;
        r.upgrades = upg;
        r.advisories = "[]".to_owned();
        let out = execute_verb(&r, "list-updates", b"{}");
        assert!(!out.ok);
        assert_eq!(out.code, "resolve-failed");

        // 2. >20 advisories for one package capped at 20, keeping highest-priority security first.
        let mut adv_items = Vec::new();
        for i in 0..25 {
            let (kind, sev) = if i == 24 {
                ("security", "Critical")
            } else if i == 23 {
                ("security", "Important")
            } else {
                ("bugfix", "None")
            };
            adv_items.push(serde_json::json!({
                "Name": format!("FEDORA-2026-{i:04}"),
                "Title": format!("title {i}\u{202e}\x1b[31m\nline2"),
                "Severity": sev,
                "Type": kind,
                "collections": { "packages": ["curl-8.18.0-17.fc44.x86_64"] }
            }));
        }
        let adv_json = serde_json::to_string(&adv_items).unwrap();
        let parsed = parse_advisories_json(&adv_json, None).unwrap();
        let list = parsed.get(&("curl".into(), "x86_64".into())).unwrap();
        assert_eq!(list.len(), MAX_ADVISORIES);
        assert_eq!(list[0].advisory_id, "FEDORA-2026-0024");
        assert_eq!(list[0].severity, "Critical");
        assert_eq!(list[1].advisory_id, "FEDORA-2026-0023");
        assert_eq!(list[1].severity, "Important");
        assert!(!list[0].title.chars().any(is_forbidden_single_line));

        // 3. String caps: 256 bytes single-line, 4096 bytes multiline (UTF-8 boundary safe).
        let long_short = sanitize_single_line(&format!("a\x00\x1b\u{202e}\u{2066}\u{061c}\n\t{}", "é".repeat(200)), MAX_SHORT_STR);
        assert!(long_short.len() <= MAX_SHORT_STR);
        assert!(!long_short.chars().any(is_forbidden_single_line));

        let long_multi = sanitize_multiline(&format!("line1\r\nline2\tcol\x00\x1b\u{202e}\u{2066}\n{}", "é".repeat(3000)), MAX_LONG_STR);
        assert!(long_multi.len() <= MAX_LONG_STR);
        assert!(long_multi.contains('\n'));
        assert!(!long_multi.chars().any(is_forbidden_multiline));

        // 4. Total reply > 512 KiB fails closed with output-limit.
        let huge_packages: Vec<PendingPackage> = (0..200)
            .map(|i| PendingPackage {
                name: format!("pkg{i:03}"),
                arch: "x86_64".into(),
                installed_evr: "1-1".into(),
                available_evr: "2-1".into(),
                repo: "updates".into(),
                action: "upgrade".into(),
                summary: "s".repeat(256),
                download_size: 100,
                advisories: (0..20)
                    .map(|j| Advisory {
                        advisory_id: format!("ADV-{i:03}-{j:02}"),
                        r#type: "security".into(),
                        severity: "Important".into(),
                        title: "t".repeat(200),
                    })
                    .collect(),
            })
            .collect();
        let list = finish_pending_list(huge_packages, String::new()).unwrap();
        let capped = VerbOutcome::ok_bounded(&list);
        assert!(!capped.ok && capped.code == "output-limit" && capped.exit == core::EXIT_FAIL);
    }

    #[test]
    fn fatal_scan_stops_before_dnf5_and_freeform_text_does_not_false_positive() {
        let mut bad_scan = FakeRunner::new();
        bad_scan.scan_rc = 2;
        assert!(!execute_verb(&bad_scan, "list-updates", b"{}").ok);
        assert!(!execute_verb(&bad_scan, "package-info", br#"{"name":"curl","arch":"x86_64"}"#).ok);
        assert!(bad_scan
            .calls
            .borrow()
            .iter()
            .all(|(p, _)| p != core::DNF5));

        // Package description mentioning "Failed to download metadata" on stdout with exit 0
        // and clean stderr must NOT false-positive as repo-failed.
        let mut r = FakeRunner::new();
        r.desc = "Tool that fixes Failed to download metadata and Importing OpenPGP key bugs.\n".to_owned();
        let out = execute_verb(&r, "package-info", br#"{"name":"curl","arch":"x86_64"}"#);
        assert!(out.ok);
    }

    #[test]
    fn edge_cases_dates_multi_collection_empty_url_non_upgrade_and_runner_errors() {
        // Leap year date accepted; non-leap Feb 29 rejected; single-digit day & 4-token date accepted.
        let cl_dates = "Changelogs for curl-8.18.0-17.fc44.x86_64\n\
* Thu Feb 29 12:00:00 2024 Leap Author <a@example.com> - 1-1\n\
- leap day change\n\
\n\
* Fri Dec  4 2026 Four Token Author <b@example.com> - 2-1\n\
- four token date\n";
        let entries = parse_changelogs(cl_dates, "curl", "x86_64").unwrap();
        assert_eq!(entries.len(), 2);
        // Sorted newest-first: Dec 4 2026 > Feb 29 2024.
        assert_eq!(entries[0].timestamp, 1_796_385_600);
        assert_eq!(entries[0].author, "Four Token Author <b@example.com> - 2-1");
        assert_eq!(entries[1].timestamp, 1_709_208_000);
        assert!(parse_changelog_header("* Sat Feb 29 12:00:00 2025 Bad Leap").is_none());

        // Multi-collection advisory JSON (array form) and empty type rejection.
        let multi_col = r#"[{"Name":"ADV-MULTI","Title":"multi","Severity":"low","Type":"bugfix","collections":[{"packages":["curl-8.18.0-17.fc44.src"]},{"packages":["curl-8.18.0-17.fc44.x86_64"]}]}]"#;
        let parsed = parse_advisories_json(multi_col, None).unwrap();
        let curl_adv = parsed.get(&("curl".into(), "x86_64".into())).unwrap();
        assert_eq!(curl_adv.len(), 1);
        assert_eq!(curl_adv[0].severity, "Low");
        let empty_type = r#"[{"Name":"ADV-1","Title":"t","Severity":"Low","Type":"","collections":{"packages":["curl-1-1.x86_64"]}}]"#;
        assert!(parse_advisories_json(empty_type, None).is_err());

        // Package info with empty URL/license succeeds; mismatched package name in repoquery -> no-update.
        let mut r = FakeRunner::new();
        r.info_header = "curl\tx86_64\t8.18.0-17.fc44\tupdates\t247605\t491603\t\t\tMinimal summary\n".to_owned();
        let out = execute_verb(&r, "package-info", br#"{"name":"curl","arch":"x86_64"}"#);
        assert!(out.ok);
        let info: PackageInfo = serde_json::from_value(out.detail).unwrap();
        assert_eq!(info.url, "");
        assert_eq!(info.license, "");

        let mut mismatch = FakeRunner::new();
        mismatch.info_header = "foo\tx86_64\t1.0-1.fc44\tupdates\t100\t200\t\tMIT\tfoo pkg\n".to_owned();
        let out_m = execute_verb(&mismatch, "package-info", br#"{"name":"foo-1.0","arch":"x86_64"}"#);
        assert!(!out_m.ok && out_m.code == "no-update");

        // Package info changelog repo failure is fatal repo-failed (does NOT silently fall back).
        let mut cl_repo = FakeRunner::new();
        cl_repo.avail_cl.clear();
        cl_repo.avail_cl_rc = 1;
        cl_repo.avail_cl_stderr = "Skipping repositories: avalonos\n".to_owned();
        let out_cl = execute_verb(&cl_repo, "package-info", br#"{"name":"curl","arch":"x86_64"}"#);
        assert!(!out_cl.ok && out_cl.code == "repo-failed");
        assert!(out_cl.detail.as_str().unwrap().contains("avalonos"));

        // Package info advisory failure without repo error fails closed (no silent empty advisories).
        let mut adv_fail = FakeRunner::new();
        adv_fail.advisories_rc = 1;
        adv_fail.advisories.clear();
        let out_af = execute_verb(&adv_fail, "package-info", br#"{"name":"curl","arch":"x86_64"}"#);
        assert!(!out_af.ok && out_af.code == "resolve-failed");

        // Installonly package-info picks newest installed EVR (kernel-core).
        let mut kern = FakeRunner::new();
        kern.info_header = "kernel-core\tx86_64\t7.3.9-200.fc44\tupdates\t50000\t100000\thttps://kernel.org\tGPLv2\tKernel\n".to_owned();
        kern.advisories = "[]".to_owned();
        kern.avail_cl.clear();
        kern.inst_cl.clear();
        let out_k = execute_verb(&kern, "package-info", br#"{"name":"kernel-core","arch":"x86_64"}"#);
        assert!(out_k.ok);
        let kinfo: PackageInfo = serde_json::from_value(out_k.detail).unwrap();
        assert_eq!(kinfo.installed_evr, "7.3.8-200.fc44");

        // List-updates filters out non-upgrade rows (e.g. Installing dependencies).
        let mut non_up = FakeRunner::new();
        non_up.table = "Package Arch Version Repository Size\nUpgrading:\n curl x86_64 0:8.18.0-17.fc44 updates 480.1 KiB\nInstalling dependencies:\n dep x86_64 0:1.0-1.fc44 updates 10 KiB\nTransaction Summary:\n".to_owned();
        let out_nu = execute_verb(&non_up, "list-updates", b"{}");
        assert!(out_nu.ok);
        let nu_list: PendingList = serde_json::from_value(out_nu.detail).unwrap();
        assert_eq!(nu_list.count, 1);
        assert_eq!(nu_list.packages[0].name, "curl");

        // Solver candidate mismatch (version or repo) fails closed.
        let mut bad_cand = FakeRunner::new();
        bad_cand.upgrades = REAL_UPGRADES.replace("8.18.0-17.fc44\tupdates", "8.18.0-17.fc44\tfedora");
        let out_bc = execute_verb(&bad_cand, "list-updates", b"{}");
        assert!(!out_bc.ok && out_bc.code == "resolve-failed");

        // Runner OutputLimit and Timeout map cleanly.
        let mut oom = FakeRunner::new();
        oom.force_err = Some(|| CoreError::OutputLimit);
        let out_oom = execute_verb(&oom, "list-updates", b"{}");
        assert!(!out_oom.ok && out_oom.code == "output-limit");

        let mut slow = FakeRunner::new();
        slow.force_err = Some(|| CoreError::Timeout);
        let out_slow = execute_verb(&slow, "list-updates", b"{}");
        assert!(!out_slow.ok && out_slow.code == "resolve-failed");

        // List request rejects extra fields and oversized bodies.
        assert!(!execute_verb(&FakeRunner::new(), "list-updates", br#"{"extra":1}"#).ok);
        assert!(!execute_verb(&FakeRunner::new(), "list-updates", &vec![b' '; REQUEST_MAX_BYTES + 1]).ok);

        // "No repositories were loaded" and lowercase "skipping repositories:" -> repo-failed.
        let mut no_repos = FakeRunner::new();
        no_repos.table = "Nothing to do.\n".to_owned();
        no_repos.table_rc = 0;
        no_repos.table_stderr = "No repositories were loaded.\n".to_owned();
        let out_nr = execute_verb(&no_repos, "list-updates", b"{}");
        assert!(!out_nr.ok && out_nr.code == "repo-failed");
    }

    #[test]
    fn installonly_kernel_listed_and_false_zero_fails_closed() {
        // 1. Mixed upgrades + installonly kernel-core + new dependencies.
        let mut r = FakeRunner::new();
        r.table = REAL_INSTALLONLY_TABLE.to_owned();
        r.upgrades = format!(
            "{REAL_UPGRADES}kernel-core\tx86_64\t7.3.9-200.fc44\tupdates\t18432000\tThe Linux kernel\n"
        );
        let out = execute_verb(&r, "list-updates", b"{}");
        assert!(out.ok, "unexpected failure: {out:?}");
        let list: PendingList = serde_json::from_value(out.detail).unwrap();
        assert_eq!(list.count, 3);
        let names: Vec<&str> = list.packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["curl", "dbus", "kernel-core"]);
        let kern = list.packages.iter().find(|p| p.name == "kernel-core").unwrap();
        assert_eq!(kern.arch, "x86_64");
        assert_eq!(kern.installed_evr, "7.3.8-200.fc44");
        assert_eq!(kern.available_evr, "7.3.9-200.fc44");
        assert_eq!(kern.repo, "updates");
        assert_eq!(kern.action, "upgrade");
        assert_eq!(kern.download_size, 18_432_000);

        // 2. Kernel-only transaction (zero Upgrading: rows) lists kernel-core, never false zero.
        let mut r_only = FakeRunner::new();
        r_only.table = "\
Package      Arch   Version          Repository Size
Installing:
 kernel-core x86_64 0:7.3.9-200.fc44 updates    136.2 MiB

Transaction Summary:
 Installing: 1 package
"
        .to_owned();
        r_only.upgrades =
            "kernel-core\tx86_64\t7.3.9-200.fc44\tupdates\t18432000\tThe Linux kernel\n".to_owned();
        r_only.advisories = "[]".to_owned();
        let out_only = execute_verb(&r_only, "list-updates", b"{}");
        assert!(out_only.ok, "kernel-only failed: {out_only:?}");
        let list_only: PendingList = serde_json::from_value(out_only.detail).unwrap();
        assert_eq!(list_only.count, 1);
        assert_eq!(list_only.packages[0].name, "kernel-core");
        assert_eq!(list_only.packages[0].action, "upgrade");

        // 3. Installonly EVR/repo mismatch fails closed.
        let mut r_mismatch = FakeRunner::new();
        r_mismatch.table = r_only.table.clone();
        r_mismatch.upgrades =
            "kernel-core\tx86_64\t7.3.9-200.fc44\tfedora\t18432000\tThe Linux kernel\n".to_owned();
        let out_mm = execute_verb(&r_mismatch, "list-updates", b"{}");
        assert!(!out_mm.ok && out_mm.code == "resolve-failed");

        // 4. Non-empty solver table with zero upgrades and zero installonly matches fails closed
        //    (NEVER returns ok: true, count: 0).
        for non_upgrade_table in [
            "Package Arch Version Repository Size\nInstalling dependencies:\n newdep x86_64 0:1.0-1.fc44 updates 10 KiB\nTransaction Summary:\n",
            "Package Arch Version Repository Size\nRemoving:\n oldpkg x86_64 0:1.0-1.fc44 @System 10 KiB\nTransaction Summary:\n",
        ] {
            let mut r_fz = FakeRunner::new();
            r_fz.table = non_upgrade_table.to_owned();
            r_fz.upgrades.clear();
            r_fz.advisories = "[]".to_owned();
            let out_fz = execute_verb(&r_fz, "list-updates", b"{}");
            assert!(!out_fz.ok, "false zero on {non_upgrade_table:?}");
            assert_eq!(out_fz.code, "resolve-failed");
            assert_eq!(out_fz.exit, core::EXIT_FAIL);
        }
    }

    #[test]
    fn tab_in_summary_preserved_and_truncated_rows_rejected() {
        let upg = "curl\tx86_64\t8.18.0-17.fc44\tupdates\t247605\tSummary\twith\ttabs\n";
        let map = parse_upgrades_enriched(upg).unwrap();
        assert_eq!(
            map.get(&("curl".into(), "x86_64".into())).unwrap().summary,
            "Summary with tabs"
        );
        assert!(parse_upgrades_enriched("curl\tx86_64\t8.18.0-17.fc44\tupdates\t247605\n").is_err());

        let hdr = "curl\tx86_64\t8.18.0-17.fc44\tupdates\t247605\t491603\thttps://curl.se/\tcurl\tSummary\twith\ttabs\n";
        let row = parse_package_info_header(hdr, "curl", "x86_64")
            .unwrap()
            .unwrap();
        assert_eq!(row.summary, "Summary with tabs");
        assert!(
            parse_package_info_header(
                "curl\tx86_64\t8.18.0-17.fc44\tupdates\t247605\t491603\thttps://curl.se/\tcurl\n",
                "curl",
                "x86_64"
            )
            .is_err()
        );
    }

    #[test]
    fn real_host_corpus_and_structured_stdout_no_false_positives() {
        let corpus_rows: Vec<(&str, &str)> = REAL_HOST_CORPUS
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.split_once('\t').expect("host corpus row must contain tab"))
            .collect();
        assert!(
            !corpus_rows.is_empty() && corpus_rows.len() <= 400,
            "unexpected corpus fixture size: {}",
            corpus_rows.len()
        );
        for required in ["libgpg-error", "sscg", "mod_ssl", "gpgme", "check-create-certificate"] {
            assert!(
                corpus_rows.iter().any(|(n, _)| *n == required),
                "missing {required} in host corpus fixture"
            );
        }

        // Feed the entire real-host keyword corpus through structured parsers and classifier.
        let mut upg_buf = String::new();
        let mut inst_buf = String::new();
        let mut info_buf = String::new();
        for (name, summary) in &corpus_rows {
            upg_buf.push_str(&format!(
                "{name}\tx86_64\t1.0-1.fc44\tupdates\t1024\t{summary}\n"
            ));
            inst_buf.push_str(&format!("{name}\tx86_64\t0.9-1.fc44\n"));
            info_buf.push_str(&format!(
                "{name}\tx86_64\t1.0-1.fc44\tupdates\t1024\t2048\thttps://example.invalid\tMIT\t{summary}\n"
            ));
        }
        assert!(detect_repo_failure(upg_buf.as_bytes(), b"", false, StdoutMode::TabDelimited, true).is_none());
        assert!(detect_repo_failure(inst_buf.as_bytes(), b"", false, StdoutMode::TabDelimited, true).is_none());
        assert!(detect_repo_failure(info_buf.as_bytes(), b"", false, StdoutMode::TabDelimited, true).is_none());
        let parsed_upg = parse_upgrades_enriched(&upg_buf).unwrap();
        assert_eq!(parsed_upg.len(), corpus_rows.len());
        let parsed_inst = parse_installed(&inst_buf).unwrap();
        assert_eq!(parsed_inst.len(), corpus_rows.len());
        let hdr = parse_package_info_header(&info_buf, "check-create-certificate", "x86_64")
            .unwrap()
            .unwrap();
        assert!(hdr.summary.contains("SSL certificate"));

        // Feed corpus package names through dnf5 upgrade table parser + classifier in <=200 chunks.
        for chunk in corpus_rows.chunks(200) {
            let mut tbl = String::from("Package Arch Version Repository Size\nUpgrading:\n");
            for (name, _) in chunk {
                tbl.push_str(&format!(" {name} x86_64 0:1.0-1.fc44 updates 1.0 KiB\n"));
            }
            tbl.push_str("Transaction Summary:\n");
            assert!(detect_repo_failure(tbl.as_bytes(), b"", true, StdoutMode::Structured, false).is_none());
            assert_eq!(parse_rpm(&tbl).unwrap().len(), chunk.len());
        }

        // End-to-end list-updates and package-info with high-risk summaries on stdout succeed.
        let mut r = FakeRunner::new();
        r.table = "\
Package       Arch   Version        Repository Size
Upgrading:
 libgpg-error x86_64 0:1.59-1.fc44  updates    200.0 KiB
 sscg         x86_64 0:3.0.5-1.fc44 updates     90.0 KiB

Transaction Summary:
 Upgrading: 2 packages
"
        .to_owned();
        r.installed = "libgpg-error\tx86_64\t1.58-1.fc44\nsscg\tx86_64\t3.0.4-1.fc44\n".to_owned();
        r.upgrades = "\
libgpg-error\tx86_64\t1.59-1.fc44\tupdates\t204800\tHandles GPG error, key import, bad signature, and refused peer certificate\n\
sscg\tx86_64\t3.0.5-1.fc44\tupdates\t92160\tSimple Signed SSL certificate generator for untrusted repos\n"
            .to_owned();
        r.advisories = "[]".to_owned();
        let out = execute_verb(&r, "list-updates", b"{}");
        assert!(out.ok, "false positive on structured upgrades: {out:?}");

        let mut r_info = FakeRunner::new();
        r_info.installed = r.installed.clone();
        r_info.info_header = "sscg\tx86_64\t3.0.5-1.fc44\tupdates\t92160\t180000\thttps://example.invalid/ssl-certificate\tGPL-3.0\tGenerates SSL certificate and checks peer certificate key import\n".to_owned();
        r_info.advisories = "[]".to_owned();
        r_info.avail_cl.clear();
        r_info.inst_cl.clear();
        let out_info = execute_verb(&r_info, "package-info", br#"{"name":"sscg","arch":"x86_64"}"#);
        assert!(out_info.ok, "false positive on package-info header: {out_info:?}");

        // Diagnostics between table rows and after Transaction Summary are fatal.
        let between_rows = b"Package Arch Version Repository Size\nUpgrading:\nGPG check FAILED\n curl x86_64 0:8.18.0-17.fc44 updates 1 KiB\nTransaction Summary:\n";
        assert!(detect_repo_failure(between_rows, b"", true, StdoutMode::Structured, false).is_some());

        // Benign non-key stderr lines do not false-positive.
        assert!(detect_repo_failure(b"", b"keyboard layout imported\nmonkey refused\n", false, StdoutMode::TabDelimited, true).is_none());

        // Real dnf5/libdnf5/librepo failures still fail closed.
        for diag in [
            "Public key import failed.",
            "The signature is valid, but the key is not trusted.",
            "Warning: skipped OpenPGP checks for 1 package from repository: avalonos",
            "Bad PGP signature",
            "Automatically importing OpenPGP key 0x12345678",
            "Failed to import OpenPGP keys: bad armor",
            "The repository does not have any OpenPGP keys configured.",
            "No matches found: no repositories are enabled.",
            "GPG verification is enabled, but GPG signature repomd.xml.asc is not available.",
        ] {
            assert!(
                detect_repo_failure(b"", diag.as_bytes(), false, StdoutMode::Structured, false).is_some(),
                "missed stderr failure: {diag}"
            );
            assert!(
                detect_repo_failure(diag.as_bytes(), b"", false, StdoutMode::Structured, false).is_some(),
                "missed anchored stdout failure: {diag}"
            );
        }
    }

    #[test]
    fn missing_disabled_and_unloaded_required_repo_fail_closed() {
        for repos in ["repo id repo name\nfedora Fedora\n", "fedora Fedora\navalonos-disabled Disabled\n", "fedora Fedora\n"] {
            let mut r = FakeRunner::new();
            r.repo_list = repos.into();
            r.table = "Nothing to do.\n".into();
            r.table_rc = 0;
            r.table_stderr.clear();
            for (verb, request) in [("list-updates", &b"{}"[..]), ("package-info", &br#"{"name":"curl","arch":"x86_64"}"#[..])] {
                let out = execute_verb(&r, verb, request);
                assert_eq!(out.code, "repo-failed");
            }
            assert!(!r.calls.borrow().iter().any(|(_, a)| a.iter().any(|v| v == "upgrade" || v == "-y")));
        }
        let mut unloaded = FakeRunner::new();
        unloaded.makecache_stderr = "Error loading repo \"avalonos\"\n".into();
        assert_eq!(execute_verb(&unloaded, "list-updates", b"{}").code, "repo-failed");
        assert_eq!(execute_verb(&unloaded, "package-info", br#"{"name":"curl","arch":"x86_64"}"#).code, "repo-failed");
    }

    #[test]
    fn fatal_stdout_diagnostics_at_all_table_positions() {
        for diag in ["Failed to download metadata for repository \"avalonos\"", "GPG check FAILED", "Importing OpenPGP key 1234", "Is this ok [y/N]", "Failed to download metadata 404", "Failed to download metadata 404 error", "GPG check FAILED code 1", "Public key import failed 1", "SSL certificate verify failed 1", "GPG check FAILED\tcode 1"] {
            for position in 0..5 {
                for rc in [0, 1] {
                    let mut r = FakeRunner::new();
                    let parts = ["Package Arch Version Repository Size\nUpgrading:\n", " curl x86_64 1-1 updates 1 KiB\n", " bash x86_64 1-1 updates 1 KiB\n", "Transaction Summary:\n"];
                    let mut table = String::new();
                    for (i, part) in parts.iter().enumerate() {
                        if i == position { table.push_str(diag); table.push('\n'); }
                        table.push_str(part);
                    }
                    if position == 4 { table.push_str(diag); table.push('\n'); }
                    r.table = table; r.table_rc = rc; r.table_stderr.clear();
                    assert_eq!(execute_verb(&r, "list-updates", b"{}").code, "repo-failed", "{diag}, {position}, {rc}");
                }
            }
        }
    }

    #[test]
    fn repo_list_requires_valid_table_and_successful_query() {
        for text in ["avalonos AvalonOS\n", "repo id repo name\nfedora Fedora\n  avalonos mirror\n", "repo id repo name\navalonos AvalonOS\0\n", "repo id repo name\navalonos AvalonOS\x01\n"] {
            let mut r = FakeRunner::new();
            r.repo_list = text.into();
            assert_eq!(execute_verb(&r, "list-updates", b"{}").code, "repo-failed", "{text:?}");
        }
        for (rc, stderr) in [(1, ""), (0, "Failed to download metadata for repository avalonos\n")] {
            let mut r = FakeRunner::new();
            r.repo_list_rc = rc;
            r.repo_list_stderr = stderr.into();
            assert_eq!(execute_verb(&r, "list-updates", b"{}").code, "repo-failed");
        }
    }

    #[test]
    fn refresh_cache_pinning_argv_separators_and_overall_deadline() {
        // 1. list-updates runs makecache --refresh first, then pins follow-ups with cacheonly=metadata.
        let r = FakeRunner::new();
        let out = execute_verb(&r, "list-updates", b"{}");
        assert!(out.ok);
        let calls = r.calls.borrow();
        let dnf_calls: Vec<&Vec<String>> = calls
            .iter()
            .filter(|(p, _)| p == core::DNF5)
            .map(|(_, a)| a)
            .collect();
        assert_eq!(dnf_calls.len(), 6);
        assert_eq!(r.timeouts.borrow().len(), 7);
        assert!(r.timeouts.borrow().iter().all(|d| *d <= OPERATION_TIMEOUT));
        assert!(dnf_calls[0].iter().any(|a| a == "makecache"));
        assert!(dnf_calls[0].iter().any(|a| a == "--refresh"));
        assert!(!dnf_calls[0].iter().any(|a| a == "--setopt=cacheonly=metadata"));
        for follow in &dnf_calls[1..] {
            assert!(
                follow.iter().any(|a| a == "--setopt=cacheonly=metadata"),
                "missing cacheonly=metadata in {follow:?}"
            );
            assert!(
                follow.iter().any(|a| a == "--setopt=metadata_expire=never"),
                "missing metadata_expire=never in {follow:?}"
            );
        }

        // 2. makecache --refresh failure stops immediately with repo-failed.
        let mut r_bad_mc = FakeRunner::new();
        r_bad_mc.makecache_rc = 1;
        r_bad_mc.makecache_stderr =
            "Failed to download metadata for repository \"avalonos\": Usable URL not found\n"
                .to_owned();
        let out_mc = execute_verb(&r_bad_mc, "list-updates", b"{}");
        assert!(!out_mc.ok && out_mc.code == "repo-failed");
        assert!(out_mc.detail.as_str().unwrap().contains("avalonos"));
        assert_eq!(
            r_bad_mc
                .calls
                .borrow()
                .iter()
                .filter(|(p, _)| p == core::DNF5)
                .count(),
            1
        );

        let mut r_key_mc = FakeRunner::new();
        r_key_mc.makecache_stderr = "Importing OpenPGP key 0xDEADBEEF\n".to_owned();
        let out_kmc = execute_verb(&r_key_mc, "list-updates", b"{}");
        assert!(!out_kmc.ok && out_kmc.code == "repo-failed");

        // 3. package-info pins follow-up queries and places `--` immediately before untrusted specs.
        let mut r_pi = FakeRunner::new();
        r_pi.avail_cl.clear(); // force installed changelog fallback too
        let out_pi = execute_verb(&r_pi, "package-info", br#"{"name":"curl","arch":"x86_64"}"#);
        assert!(out_pi.ok);
        let pi_calls = r_pi.calls.borrow();
        let pi_dnf: Vec<&Vec<String>> = pi_calls
            .iter()
            .filter(|(p, _)| p == core::DNF5)
            .map(|(_, a)| a)
            .collect();
        assert_eq!(pi_dnf.len(), 8);
        let pi_dnf = &pi_dnf[2..];
        let check_sep = |argv: &[String], expected_arg: &str| {
            let pos = argv
                .iter()
                .position(|a| a == "--")
                .expect("missing -- separator");
            assert_eq!(argv.get(pos + 1).map(String::as_str), Some(expected_arg));
            assert_eq!(argv.len(), pos + 2);
        };
        // Header (first query)
        check_sep(pi_dnf[0], "curl");
        // Installed (pinned)
        assert!(pi_dnf[1].iter().any(|a| a == "--setopt=cacheonly=metadata"));
        assert!(pi_dnf[1].iter().any(|a| a == "--setopt=metadata_expire=never"));
        check_sep(pi_dnf[1], "curl");
        // Description (pinned)
        assert!(pi_dnf[2].iter().any(|a| a == "--setopt=cacheonly=metadata"));
        assert!(pi_dnf[2].iter().any(|a| a == "--setopt=metadata_expire=never"));
        check_sep(pi_dnf[2], "curl-8.18.0-17.fc44.x86_64");
        // Advisories (pinned via dnf_readonly_cached)
        assert!(pi_dnf[3].iter().any(|a| a == "--setopt=cacheonly=metadata"));
        assert!(pi_dnf[3].iter().any(|a| a == "--setopt=metadata_expire=never"));
        // Available changelogs (metadata_expire=never, no cacheonly=metadata)
        assert!(pi_dnf[4].iter().any(|a| a == "--setopt=metadata_expire=never"));
        check_sep(pi_dnf[4], "curl-8.18.0-17.fc44.x86_64");
        // Installed changelogs (pinned)
        assert!(pi_dnf[5].iter().any(|a| a == "--setopt=cacheonly=metadata"));
        assert!(pi_dnf[5].iter().any(|a| a == "--setopt=metadata_expire=never"));
        check_sep(pi_dnf[5], "curl-8.18.0-16.fc44.x86_64");

        // 4. Expired overall deadline fails immediately with Timeout before invoking dnf5.
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let r_exp = FakeRunner::new();
        assert!(matches!(
            list_pending_with_deadline(&r_exp, expired),
            Err(ListError::Timeout)
        ));
        let req = PackageInfoRequest {
            name: "curl".into(),
            arch: "x86_64".into(),
        };
        assert!(matches!(
            package_info_with_deadline(&r_exp, &req, expired),
            Err(ListError::Timeout)
        ));
        assert!(r_exp.calls.borrow().is_empty());
    }

    #[test]
    fn advisory_255_byte_bound_and_changelog_edge_cases() {
        // 1. Multi-package Bodhi advisory with unrelated >128-byte (<=255-byte) .src, .nosrc,
        //    and feature subpackage does not fail advisory parsing for curl.x86_64.
        let long_feat = format!("rust-{}devel", "feature+x-".repeat(19)); // 200 bytes, <= 255
        let adv_json = serde_json::json!([{
            "Name": "FEDORA-2026-LONGPKG",
            "Title": "multi-package advisory",
            "Severity": "Moderate",
            "Type": "security",
            "collections": {
                "packages": [
                    format!("{long_feat}-1.0.0-1.fc44.src"),
                    format!("{long_feat}-1.0.0-1.fc44.nosrc"),
                    format!("{long_feat}-1.0.0-1.fc44.noarch"),
                    "curl-8.18.0-17.fc44.x86_64"
                ]
            }
        }])
        .to_string();
        let mut wanted = BTreeSet::new();
        wanted.insert(("curl".to_owned(), "x86_64".to_owned()));
        let map = parse_advisories_json(&adv_json, Some(&wanted)).unwrap();
        assert_eq!(map.get(&("curl".into(), "x86_64".into())).unwrap().len(), 1);
        let map_all = parse_advisories_json(&adv_json, None).unwrap();
        assert_eq!(map_all.len(), 1);
        assert!(map_all.contains_key(&("curl".into(), "x86_64".into())));

        // Over 255-byte RPM name or .rpm arch in advisory still rejected.
        let too_long_name = "a".repeat(256);
        let bad_long = serde_json::json!([{
            "Name": "ADV-BAD",
            "Title": "bad",
            "Severity": "Low",
            "Type": "bugfix",
            "collections": { "packages": [format!("{too_long_name}-1.0-1.fc44.noarch")] }
        }])
        .to_string();
        assert!(parse_advisories_json(&bad_long, None).is_err());

        let bad_rpm_arch = r#"[{"Name":"ADV-BAD","Title":"bad","Severity":"Low","Type":"bugfix","collections":{"packages":["curl-1.0-1.fc44.rpm"]}}]"#;
        assert!(parse_advisories_json(bad_rpm_arch, None).is_err());

        // 2. "Changelogs for ..." prose inside an entry body does not break parsing.
        let body_phrase = "Changelogs for curl-8.18.0-17.fc44.x86_64\n\
* Fri Dec 04 12:00:00 2026 Jan Macku <jamacku@redhat.com> - 8.18.0-17\n\
- summary line\n\
Changelogs for upstream releases are now at https://curl.se/changes.html\n";
        let cl = parse_changelogs(body_phrase, "curl", "x86_64").unwrap();
        assert_eq!(cl.len(), 1);
        assert!(cl[0]
            .text
            .contains("Changelogs for upstream releases are now at https://curl.se/changes.html"));

        // 3. Available changelog non-zero exit (non-repo failure) falls back to installed.
        let mut r_fb = FakeRunner::new();
        r_fb.avail_cl.clear();
        r_fb.avail_cl_rc = 1;
        r_fb.avail_cl_stderr.clear();
        let out_fb = execute_verb(&r_fb, "package-info", br#"{"name":"curl","arch":"x86_64"}"#);
        assert!(out_fb.ok);
        let info_fb: PackageInfo = serde_json::from_value(out_fb.detail).unwrap();
        assert_eq!(info_fb.changelog_source, "installed");
        assert_eq!(info_fb.changelog.len(), MAX_CHANGELOG_ENTRIES);
    }

    #[test]
    fn reply_boundary_sorting_multiarch_missing_installed_bad_desc_and_locked_dispatch() {
        // 1. Exact MAX_REPLY_BYTES vs MAX_REPLY_BYTES + 1 (including trailing '\n').
        let probe = serde_json::to_vec(&serde_json::json!({
            "type": "result",
            "ok": true,
            "code": "ok",
            "detail": "",
        }))
        .unwrap();
        let exact_payload_len = MAX_REPLY_BYTES - probe.len() - 1;
        let exact = "a".repeat(exact_payload_len);
        let ok_exact = VerbOutcome::ok_bounded(&exact);
        assert!(ok_exact.ok && ok_exact.code == "ok" && ok_exact.exit == core::EXIT_OK);
        let over = "a".repeat(exact_payload_len + 1);
        let err_over = VerbOutcome::ok_bounded(&over);
        assert!(
            !err_over.ok
                && err_over.code == "output-limit"
                && err_over.exit == core::EXIT_FAIL
        );

        // Oversized PackageInfo payload (> 512 KiB) fails closed with output-limit.
        let huge_info = PackageInfo {
            name: "curl".into(),
            arch: "x86_64".into(),
            installed_evr: "1-1".into(),
            available_evr: "2-1".into(),
            repo: "updates".into(),
            summary: "s".into(),
            description: "d".repeat(MAX_REPLY_BYTES),
            url: String::new(),
            license: String::new(),
            download_size: 1,
            install_size: 1,
            changelog: Vec::new(),
            advisories: Vec::new(),
            changelog_source: "available".into(),
        };
        let capped_info = VerbOutcome::ok_bounded(&huge_info);
        assert!(
            !capped_info.ok
                && capped_info.code == "output-limit"
                && capped_info.exit == core::EXIT_FAIL
        );

        // 2. Canonical (name, arch) sorting with unsorted multi-arch input.
        let mut r_sort = FakeRunner::new();
        r_sort.table = "\
Package Arch   Version          Repository Size
Upgrading:
 libcurl x86_64 0:8.18.0-17.fc44 updates    468.7 KiB
 dbus    x86_64 1:1.16.6-1.fc44  updates      7.7 KiB
 libcurl i686   0:8.18.0-17.fc44 updates    498.0 KiB

Transaction Summary:
 Upgrading: 3 packages
"
        .to_owned();
        let out_sort = execute_verb(&r_sort, "list-updates", b"{}");
        assert!(out_sort.ok);
        let sorted: PendingList = serde_json::from_value(out_sort.detail).unwrap();
        let keys: Vec<(&str, &str)> = sorted
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p.arch.as_str()))
            .collect();
        assert_eq!(
            keys,
            vec![("dbus", "x86_64"), ("libcurl", "i686"), ("libcurl", "x86_64")]
        );

        // 3. package-info missing installed package -> no-update; bad desc -> repo-failed / resolve-failed.
        let mut r_no_inst = FakeRunner::new();
        r_no_inst.installed = "dbus\tx86_64\t1:1.16.4-2.fc44\n".to_owned();
        let out_ni = execute_verb(
            &r_no_inst,
            "package-info",
            br#"{"name":"curl","arch":"x86_64"}"#,
        );
        assert!(!out_ni.ok && out_ni.code == "no-update");

        let mut r_desc_rc = FakeRunner::new();
        r_desc_rc.desc_rc = 1;
        let out_dr = execute_verb(
            &r_desc_rc,
            "package-info",
            br#"{"name":"curl","arch":"x86_64"}"#,
        );
        assert!(!out_dr.ok && out_dr.code == "repo-failed");

        let mut r_desc_nul = FakeRunner::new();
        r_desc_nul.desc = "bad\0desc\n".to_owned();
        let out_dn = execute_verb(
            &r_desc_nul,
            "package-info",
            br#"{"name":"curl","arch":"x86_64"}"#,
        );
        assert!(!out_dn.ok && out_dn.code == "resolve-failed");

        // 4. execute_verb_locked lock failure (unsafe dir -> lock-failed, zero calls) & parity.
        let bad_root = tempfile::tempdir().unwrap();
        fs::create_dir_all(bad_root.path().join("run/avalonos")).unwrap();
        fs::set_permissions(
            bad_root.path().join("run/avalonos"),
            fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let r_locked_fail = FakeRunner::new();
        let out_lf = execute_verb_locked(&r_locked_fail, bad_root.path(), "list-updates", b"{}");
        assert!(!out_lf.ok && out_lf.code == "lock-failed" && out_lf.exit == core::EXIT_FAIL);
        assert!(r_locked_fail.calls.borrow().is_empty());

        let out_lf_pi = execute_verb_locked(
            &r_locked_fail,
            bad_root.path(),
            "package-info",
            br#"{"name":"curl","arch":"x86_64"}"#,
        );
        assert!(
            !out_lf_pi.ok && out_lf_pi.code == "lock-failed" && out_lf_pi.exit == core::EXIT_FAIL
        );
        assert!(r_locked_fail.calls.borrow().is_empty());

        let ok_root = tempfile::tempdir().unwrap();
        fs::create_dir_all(ok_root.path().join("run")).unwrap();
        let r_ok_locked = FakeRunner::new();
        let r_ok_plain = FakeRunner::new();
        assert_eq!(
            execute_verb_locked(&r_ok_locked, ok_root.path(), "list-updates", b"{}"),
            execute_verb(&r_ok_plain, "list-updates", b"{}")
        );
        assert_eq!(
            execute_verb_locked(
                &r_ok_locked,
                ok_root.path(),
                "package-info",
                br#"{"name":"curl","arch":"x86_64"}"#
            ),
            execute_verb(
                &r_ok_plain,
                "package-info",
                br#"{"name":"curl","arch":"x86_64"}"#
            )
        );
        assert_eq!(
            execute_verb_locked(&r_ok_locked, ok_root.path(), "unknown-verb", b"{}"),
            execute_verb(&r_ok_plain, "unknown-verb", b"{}")
        );
        assert!(is_known_verb("list-updates"));
        assert!(is_known_verb("package-info"));
        assert!(!is_known_verb("update-all"));

        // 5. read_request_bytes boundary check.
        let exact_req = vec![b' '; REQUEST_MAX_BYTES];
        assert_eq!(
            read_request_bytes(exact_req.as_slice(), REQUEST_MAX_BYTES)
                .unwrap()
                .len(),
            REQUEST_MAX_BYTES
        );
        let over_req = vec![b' '; REQUEST_MAX_BYTES + 1];
        assert!(matches!(
            read_request_bytes(over_req.as_slice(), REQUEST_MAX_BYTES),
            Err(ListError::InvalidInput(_))
        ));
    }
}
