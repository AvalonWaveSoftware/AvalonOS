//! Software Center privilege boundaries. The library dispatches read-only verbs;
//! separate privileged wrappers authorize and execute mutating transactions.
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
pub mod autoupdate;
pub mod sysimage_repair;
pub mod autorun;
pub mod repo_keys;
pub mod rpm_parse;
pub mod updatelist;
mod confusables;
mod readonly;

const MAX_REQUEST: u64 = 4 * 1024 * 1024;
const ID: &str = "/usr/bin/id";
const GETENT: &str = "/usr/bin/getent";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyRequest {}

fn command_output(path: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    let mut child = Command::new(path).args(args).env_clear()
        .env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut out = Vec::new();
    let result = child.stdout.take().ok_or_else(|| io::Error::other("missing stdout"))?
        .take(65537).read_to_end(&mut out);
    if result.is_err() || out.len() > 65536 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("child output invalid"));
    }
    if !child.wait()?.success() { return Err(io::Error::other("child failed")); }
    Ok(out)
}

fn authorized() -> bool {
    let Ok(uid) = std::env::var("PKEXEC_UID") else { return false };
    if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) || uid.parse::<u32>().is_err() { return false; }
    let Ok(group) = command_output(GETENT, &["group", "wheel"]) else { return false };
    let Ok(group) = std::str::from_utf8(&group) else { return false };
    let Some(gid) = group.trim_end().split(':').nth(2).and_then(|s| s.parse::<u32>().ok()) else { return false };
    let Ok(groups) = command_output(ID, &["-G", "--", &uid]) else { return false };
    let Ok(groups) = std::str::from_utf8(&groups) else { return false };
    groups.split_ascii_whitespace().any(|g| g.parse::<u32>() == Ok(gid))
}

/// Validate package arguments before they may be handed to a package manager.
pub fn valid_names(names: &[String]) -> bool {
    if names.is_empty() || names.len() > 200 { return false; }
    let Ok(pattern) = regex::Regex::new(r"^[A-Za-z0-9._+~^:][A-Za-z0-9._+~^:-]{0,254}$") else { return false };
    let mut bytes = 0usize;
    for name in names {
        let Some(n) = bytes.checked_add(name.len()).and_then(|n| n.checked_add(1)) else { return false };
        bytes = n;
        if bytes > 65536 || !pattern.is_match(name) || name.to_ascii_lowercase().ends_with(".rpm") { return false; }
    }
    true
}

/// Refuse display names confusable with built-in sources.
pub fn valid_source_name(name: &str) -> bool {
    let count = name.chars().count();
    if count == 0 || count > 80 || name.chars().any(|c| c.is_control() || c == '$' || matches!(c as u32, 0x00ad | 0x0600..=0x0605 | 0x061c | 0x06dd | 0x070f | 0x0890..=0x0891 | 0x08e2 | 0x180e | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0x110bd | 0x110cd | 0x13430..=0x1343f | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0001 | 0xe0020..=0xe007f)) { return false; }
    let folded = confusables::skeleton(&confusables::casefold(name));
    // Some uppercase prototypes (such as Greek digamma) lose their ASCII
    // mapping when case-folded first. Check their original skeleton as well.
    let original = confusables::skeleton(&confusables::casefold(&confusables::skeleton(name)));
    // U+1959 resembles ASCII u but is not in Unicode 17's confusables data.
    let tai_le: String = name.chars().map(|c| if c == '\u{1959}' { 'u' } else { c }).collect();
    let tai_le = confusables::skeleton(&confusables::casefold(&tai_le));
    let compact = |s: &str| s.chars().filter(|&c| c != ' ').collect::<String>();
    let folded_compact = compact(&folded);
    let original_compact = compact(&original);
    let tai_le_compact = compact(&tai_le);
    !["Fedora", "AvalonOS", "Flathub", "RPM Fusion"].iter().any(|builtin| {
        let protected = confusables::skeleton(&confusables::casefold(builtin));
        let protected_compact = compact(&protected);
        folded == protected || folded_compact == protected_compact ||
            original == protected || original_compact == protected_compact ||
            tai_le == protected || tai_le_compact == protected_compact
    })
}

fn result<T: serde::Serialize>(ok: bool, code: &str, detail: T) -> bool {
    let value = serde_json::json!({"type":"result", "ok":ok, "code":code, "detail":detail});
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{value}").is_ok()
}

fn lock() -> io::Result<std::fs::File> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    match std::fs::DirBuilder::new().mode(0o755).create("/run/avalonos") {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    let dir = std::fs::symlink_metadata("/run/avalonos")?;
    if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0 {
        return Err(io::Error::other("invalid lock directory"));
    }
    let file = std::fs::OpenOptions::new().read(true).write(true).create(true)
        .mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/run/avalonos/sc.lock")?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other("invalid lock file"));
    }
    file.lock()?;
    Ok(file)
}

/// Entry point used by each separately compiled wrapper.
pub fn run(verbs: &[&str]) -> i32 {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 || !verbs.contains(&args[1].as_str()) || !["repo-list", "remote-list", "docs-state"].contains(&args[1].as_str()) {
        result(false, "invalid-input", "Unknown verb or arguments"); return 2;
    }
    if std::env::set_current_dir("/").is_err() || !authorized() {
        result(false, "unauthorized", "Caller authorization failed"); return 1;
    }
    // Keep sc.lock and non-dnf5 children under umask 077; readonly::SystemRunner sets 027 only for dnf5.
    let _ = nix::sys::stat::umask(nix::sys::stat::Mode::S_IRWXG | nix::sys::stat::Mode::S_IRWXO);
    let mut input = Vec::new();
    if io::stdin().lock().take(MAX_REQUEST + 1).read_to_end(&mut input).is_err() || input.len() as u64 > MAX_REQUEST {
        result(false, "invalid-input", "Invalid request size"); return 2;
    }
    let _lock = match lock() {
        Ok(lock) => lock,
        Err(_) => { result(false, "lock-failed", "Unable to acquire Software Center lock"); return 1; }
    };
    if let Some(response) = readonly::dispatch(&readonly::SystemRunner, &args[1], &input) {
        return match response {
            Ok(detail) => if result(true, "ok", detail) { 0 } else { 1 },
            Err("invalid-input") => { result(false, "invalid-input", "Invalid request schema"); 2 },
            Err(code) => { result(false, code, "Unable to read system state"); 1 },
        };
    }
    result(false, "invalid-input", "Unknown verb or arguments"); 2
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn names_reject_patterns_and_paths() {
        for s in ["x.rpm", "X.RPM", "/tmp/x", "x*", "@group", "-x", "x y"] { assert!(!valid_names(&[s.into()])); }
        assert!(valid_names(&["package-1.2:3.x86_64".into()]));
        assert!(!valid_names(&vec!["x".into(); 201]));
    }
    #[test] fn protected_names() {
        for s in ["Fedora", "Ｆｅｄｏｒａ", "Fedоra", "FEDORA", "F℮dora", "𝐅𝐞𝐝𝐨𝐫𝐚", "Ϝedora", "R P M Fusion", "RPMFusion", "Flathᥙb", "AvaIonOS", "bad\u{202e}name", "bad$name", "bad\nname"] {
            assert!(!valid_source_name(s), "accepted {s:?}");
        }
        for s in ["Example source", "Fedora Tools Mirror"] {
            assert!(valid_source_name(s), "rejected {s:?}");
        }
    }
    #[test] fn strict_empty_schema() {
        assert!(serde_json::from_str::<EmptyRequest>("{}").is_ok());
        assert!(serde_json::from_str::<EmptyRequest>("{\"extra\":1}").is_err());
    }
}

/// Repo id that must fail closed. Longer ids such as `avalonos-testing` are not this id.
const AVALONOS_REPO_ID: &str = "avalonos";

/// Quoted repository id immediately after `marker`, compared as a whole token.
/// dnf5 5.4.9 writes `Error loading repo "<id>"` and `for repository "<id>"`.
fn quoted_repo_id_is_avalonos(line: &str, marker: &str) -> bool {
    let mut rest = line;
    while let Some(index) = rest.find(marker) {
        let after = rest[index + marker.len()..].trim_start();
        if let Some(quoted) = after.strip_prefix('"') {
            if let Some((id, _)) = quoted.split_once('"') {
                if id == AVALONOS_REPO_ID {
                    return true;
                }
            }
        }
        rest = &rest[index + marker.len()..];
    }
    false
}

/// `Skipping repositories:` is a comma- and whitespace-separated list of repo ids.
fn skipping_repositories_lists_avalonos(line: &str) -> bool {
    let Some((_, list)) = line.split_once("Skipping repositories:") else { return false };
    list.split(|c: char| c == ',' || c.is_whitespace()).any(|token| token == AVALONOS_REPO_ID)
}

fn line_reports_avalonos_repo(line: &str) -> bool {
    skipping_repositories_lists_avalonos(line)
        || quoted_repo_id_is_avalonos(line, "Error loading repo")
        || (line.contains("Failed to download metadata") && quoted_repo_id_is_avalonos(line, "for repository"))
}

/// Recognize DNF5 diagnostics for an unavailable AvalonOS repository.
///
/// libdnf5 5.4.9 logs `Error loading repo "<id>" (skipping due to "skip_if_unavailable=true"):`
/// and `Failed to download metadata (<source>: "<url>") for repository "<id>": <reason>`.
/// A `Skipping repositories:` line is a comma/space separated id list. Only the exact id
/// `avalonos` is a failure.
pub fn avalonos_repo_failed(stdout: &[u8], stderr: &[u8]) -> bool {
    [stdout, stderr].iter().any(|bytes| {
        let text = String::from_utf8_lossy(bytes);
        text.lines().any(line_reports_avalonos_repo)
    })
}

#[cfg(test)]
mod avalonos_diagnostics_tests {
    #[test]
    fn dnf_549_avalonos_metadata_and_skip_are_errors() {
        // Captured from dnf5 5.4.9.0 (libdnf5 5.4.9.0) and the format strings in
        // libdnf5/repo/repo_sack.cpp. The list form is comma/space separated.
        let failures = [
            "Error loading repo \"avalonos\" (skipping due to \"skip_if_unavailable=true\"):",
            "2026-12-13T22:42:16+0000 [2160626] WARNING Error loading repo \"avalonos\" (skipping due to \"skip_if_unavailable=true\"):",
            "Failed to download metadata (baseurl: \"file:///tmp/no-such-avalonos-repo\") for repository \"avalonos\": Cannot download repomd.xml",
            "Failed to download metadata (metalink: \"https://example.invalid/metalink\") for repository \"avalonos\": Status code: 404",
            "Failed to download metadata (librepo) for repository \"avalonos\"",
            "Skipping repositories: avalonos",
            "Skipping repositories: fedora, avalonos, updates",
            "Skipping repositories: rpmfusion-free,avalonos",
            "Skipping repositories: avalonos-testing, avalonos",
        ];
        for message in failures {
            assert!(super::avalonos_repo_failed(b"", message.as_bytes()), "missed {message}");
            assert!(super::avalonos_repo_failed(message.as_bytes(), b""), "missed stdout {message}");
        }
        let ok = [
            "",
            "Repositories loaded.",
            "Skipping repositories: rpmfusion-free",
            "Skipping repositories: avalonos-testing",
            "Skipping repositories: avalonos-testing, rpmfusion-free",
            "Skipping repositories: myavalonos",
            "Error loading repo \"avalonos-testing\" (skipping due to \"skip_if_unavailable=true\"):",
            "2026-12-13T22:42:16+0000 [2160626] WARNING Error loading repo \"avalonos-testing\" (skipping due to \"skip_if_unavailable=true\"):",
            "Failed to download metadata (baseurl: \"file:///tmp/no-such-avalonos-repo\") for repository \"avalonos-testing\": Cannot download repomd.xml",
            ">>> Curl error (37): Could not read a file:// file for file:///tmp/no-such-avalonos-repo/repodata/repomd.xml",
        ];
        for message in ok {
            assert!(!super::avalonos_repo_failed(b"", message.as_bytes()), "false positive {message}");
        }
    }
}

/// Fixed, non-interactive metadata refresh before any affirmative CLI transaction.
pub const METADATA_REFRESH: &[&str] = &[
    "--assumeno", "--refresh", "--setopt=avalonos.skip_if_unavailable=0",
    "--setopt=sslverify=1", "makecache",
];
/// Copy repository-affecting global options from the actual command, in order.
/// Stop at the command or `--` so package names cannot become options.
pub fn repository_arguments(transaction: &[String]) -> Result<Vec<String>, &'static str> {
    let mut result = Vec::new();
    let mut i = 0;
    while i < transaction.len() {
        let arg = &transaction[i];
        if !arg.starts_with('-') || arg == "--" { break; }
        if ["--repo", "--enablerepo", "--disablerepo", "--enable-repo", "--disable-repo", "--setopt"].contains(&arg.as_str()) {
            let value = transaction.get(i + 1).ok_or("missing repository option value")?;
            result.push(arg.clone()); result.push(value.clone()); i += 2; continue;
        }
        if ["--repo=", "--enablerepo=", "--disablerepo=", "--enable-repo=", "--disable-repo=", "--setopt="].iter().any(|prefix| arg.starts_with(prefix)) {
            if !arg.starts_with("--setopt=cacheonly=") && !arg.starts_with("--setopt=metadata_expire=") { result.push(arg.clone()); }
        } else if arg != "-y" && arg != "--assumeno" {
            return Err("unsupported transaction option");
        }
        i += 1;
    }
    Ok(result)
}

pub fn metadata_refresh_args(repo_args: &[String]) -> Vec<String> {
    let mut args = vec!["--assumeno".into(), "--refresh".into()];
    args.extend_from_slice(repo_args);
    args.push("makecache".into());
    args
}
pub fn metadata_refresh_ok(out: &std::process::Output) -> bool {
    if !out.status.success() { return false; }
    [&out.stdout, &out.stderr].iter().all(|stream| {
        let Ok(text) = std::str::from_utf8(stream) else { return false };
        let lower = text.to_ascii_lowercase();
        !lower.contains("failed to download metadata")
            && !lower.contains("error loading repo")
            && !lower.lines().any(|line| line.contains("key") && (line.contains("import") || line.contains("refus")))
            && !lower.contains("skipping repositories:")
            && !lower.contains("importing gpg key")
            && !lower.contains("import gpg key")
            && !lower.contains("import the key")
            && !lower.contains("importing key")
            && !lower.contains("key import")
            && !lower.contains("import key")
            && !lower.contains("is this ok")
    })
}

#[cfg(test)]
mod metadata_refresh_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    fn output(status: i32, stderr: &[u8]) -> std::process::Output {
        std::process::Output { status: std::process::ExitStatus::from_raw(status << 8), stdout: vec![], stderr: stderr.to_vec() }
    }
    #[test]
    fn selection_copies_repo_options_in_order_without_package_arguments() {
        let transaction: Vec<String> = ["--setopt=sslverify=1", "--disablerepo", "*", "--enablerepo=extra", "--repo=origin", "--setopt=origin.priority=10", "--setopt=cacheonly=metadata", "-y", "install", "--", "--repo=hostile"].iter().map(|s| (*s).to_owned()).collect();
        let selection = repository_arguments(&transaction).unwrap();
        assert_eq!(selection, vec!["--setopt=sslverify=1", "--disablerepo", "*", "--enablerepo=extra", "--repo=origin", "--setopt=origin.priority=10"]);
        assert_eq!(metadata_refresh_args(&selection), vec!["--assumeno", "--refresh", "--setopt=sslverify=1", "--disablerepo", "*", "--enablerepo=extra", "--repo=origin", "--setopt=origin.priority=10", "makecache"]);
        assert!(repository_arguments(&["--repo".into()]).is_err());
    }
    #[test]
    fn refresh_refuses_failures_and_key_prompts_even_on_success() {
        assert!(metadata_refresh_ok(&output(0, b"Metadata cache created.\n")));
        assert!(!metadata_refresh_ok(&output(1, b"")));
        for text in ["Importing OpenPGP key 123", "Import key?", "Key import refused", "Failed to download metadata for repository fedora", "Skipping repositories: fedora", "Is this ok [y/N]:"] {
            assert!(!metadata_refresh_ok(&output(0, text.as_bytes())), "{text}");
        }
        assert!(!metadata_refresh_ok(&output(0, &[0xff])));
    }
}
