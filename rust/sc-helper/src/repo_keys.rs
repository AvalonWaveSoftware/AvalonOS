//! Refuse a DNF transaction until every enabled repository key is already in the rpmdb.
//! The check reads fingerprints only. It never imports a key.

use std::collections::BTreeSet;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

pub const DNF5: &str = "/usr/bin/dnf5";
pub const GPG: &str = "/usr/bin/gpg";
pub const RPMKEYS: &str = "/usr/bin/rpmkeys";
pub const DUMP_ARG: &str = "--dump-repo-config=*";
pub const CHECK_FAILED: &str = "repository key check failed";
pub const UNSUPPORTED_LOCATION: &str = "unsupported-key-location";
/// Disabled repository. Existing transaction fakes return this so a key check
/// adds no `gpg` or `rpmkeys` call and does not consult the host rpmdb.
pub const BENIGN_DUMP: &str = "======== \"disabled-example\" repository configuration: ========\nenabled = 0\ngpgkey = https://example.invalid/not-used\n";

const KEY_PREFIX: &str = "/etc/pki/rpm-gpg/";
const MAX_OUTPUT: usize = 1024 * 1024;
const MAX_KEY_BYTES: u64 = 1024 * 1024;
const MAX_REPOS: usize = 1024;
const MAX_KEYS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub struct TrustError {
    pub message: String,
}

pub fn untrusted_message(repo: &str, fingerprint: &str) -> String {
    format!("repository key not yet trusted: {repo} {fingerprint}")
}

fn failure(repo: Option<&str>, reason: &'static str) -> TrustError {
    let repo = repo.filter(|id| valid_repo_id(id)).unwrap_or("-");
    TrustError { message: format!("{CHECK_FAILED}: {repo} {reason}") }
}

// Parser-local errors are remapped at the boundary with the appropriate context.
fn failed() -> TrustError { failure(None, "dump-unparsable") }

struct KeyHome(PathBuf);

impl Drop for KeyHome {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

fn create_keyhome_in(parent: &Path) -> Result<KeyHome, ()> {
    let mut random = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut random)).map_err(|_| ())?;
    let name = random.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let path = parent.join(format!("avalonos-keycheck-{name}"));
    std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(|_| ())?;
    let home = KeyHome(path);
    let meta = std::fs::symlink_metadata(&home.0).map_err(|_| ())?;
    if !meta.file_type().is_dir() || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
        return Err(());
    }
    Ok(home)
}

fn create_keyhome() -> Result<KeyHome, ()> { create_keyhome_in(Path::new("/tmp")) }

fn untrusted(repo: &str, fingerprint: &str) -> TrustError {
    TrustError { message: untrusted_message(repo, fingerprint) }
}

/// Check enabled repository keys. `run` executes one fixed argv with a cleared
/// environment and returns stdout only when the child exits 0.
pub fn ensure_trusted(run: impl FnMut(&'static str, &[&str]) -> Result<Vec<u8>, ()>) -> Result<(), TrustError> {
    ensure_trusted_resolved(run, canonicalize_key)
}

/// Apply the transaction's repository options to the configuration dump too.
pub fn ensure_trusted_for(
    mut run: impl FnMut(&'static str, &[&str]) -> Result<Vec<u8>, ()>,
    repo_args: &[String],
) -> Result<(), TrustError> {
    ensure_trusted(|program, args| {
        if program != DNF5 { return run(program, args); }
        let mut selected: Vec<&str> = vec!["--assumeno"];
        selected.extend(repo_args.iter().map(String::as_str));
        selected.push(DUMP_ARG);
        run(program, &selected)
    })
}

/// Same check with an injected path resolver. Tests pass an identity resolver
/// so fixtures do not touch the host key directory.
pub fn ensure_trusted_resolved(
    run: impl FnMut(&'static str, &[&str]) -> Result<Vec<u8>, ()>,
    resolve: impl Fn(&str) -> Result<String, ()>,
) -> Result<(), TrustError> {
    ensure_trusted_with_home(run, resolve, create_keyhome)
}

fn ensure_trusted_with_home(
    mut run: impl FnMut(&'static str, &[&str]) -> Result<Vec<u8>, ()>,
    resolve: impl Fn(&str) -> Result<String, ()>,
    create_home: impl Fn() -> Result<KeyHome, ()>,
) -> Result<(), TrustError> {
    let dump = run(DNF5, &["--assumeno", DUMP_ARG]).map_err(|_| failure(None, "dump-failed"))?;
    let repos = parse_dump(&dump)?;
    let mut needed: Vec<(String, String)> = Vec::new();
    for repo in &repos {
        if !repo.enabled {
            continue;
        }
        if repo.keys.is_empty() {
            return Err(failure(Some(&repo.id), "no-gpgkey"));
        }
        for url in &repo.keys {
            let Some(path) = lexical_key_path(url) else {
                return Err(failure(Some(&repo.id), "key-file-untrusted"));
            };
            let resolved = resolve(&path).map_err(|_| failure(Some(&repo.id), "key-path-unresolved"))?;
            if !is_key_file(&resolved) {
                return Err(failure(Some(&repo.id), "key-file-untrusted"));
            }
            needed.push((repo.id.clone(), resolved));
            if needed.len() > MAX_KEYS {
                return Err(failure(Some(&repo.id), "too-many-keys"));
            }
        }
    }
    if needed.is_empty() {
        return Ok(());
    }
    let mut required: Vec<(String, String)> = Vec::new();
    for (repo, path) in &needed {
        let home = create_home().map_err(|_| failure(Some(repo), "keyhome-failed"))?;
        let home_path = home.0.to_str().ok_or_else(|| failure(Some(repo), "keyhome-failed"))?;
        let shown = run(
            GPG,
            &[
                "--batch",
                "--homedir",
                home_path,
                "--no-options",
                "--no-default-keyring",
                "--show-keys",
                "--with-colons",
                "--",
                path,
            ],
        )
        .map_err(|_| failure(Some(repo), "gpg-failed"))?;
        for fingerprint in primary_fingerprints(&shown).map_err(|_| failure(Some(repo), "gpg-output-unparsable"))? {
            required.push((repo.clone(), fingerprint));
        }
    }
    let listed = run(RPMKEYS, &["--list"]).map_err(|_| failure(None, "rpmkeys-failed"))?;
    let trusted = trusted_fingerprints(&listed).map_err(|_| failure(None, "rpmkeys-output-unparsable"))?;
    for (repo, fingerprint) in &required {
        if !trusted.contains(fingerprint) {
            return Err(untrusted(repo, fingerprint));
        }
    }
    Ok(())
}

struct Repo {
    id: String,
    enabled: bool,
    keys: Vec<String>,
    saw_enabled: bool,
    saw_gpgkey: bool,
}

fn parse_dump(bytes: &[u8]) -> Result<Vec<Repo>, TrustError> {
    if bytes.is_empty() || bytes.len() > MAX_OUTPUT || bytes.contains(&0) {
        return Err(failed());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| failed())?;
    let mut repos: Vec<Repo> = Vec::new();
    let mut current: Option<Repo> = None;
    let mut saw_header = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(id) = parse_header(line)? {
            if let Some(repo) = current.take() {
                repos.push(repo);
            }
            if repos.len() >= MAX_REPOS || repos.iter().any(|repo| repo.id == id) {
                return Err(failed());
            }
            current = Some(Repo { id, enabled: true, keys: Vec::new(), saw_enabled: false, saw_gpgkey: false });
            saw_header = true;
            continue;
        }
        let Some((key, value)) = assignment(line).map_err(|_| failure(current.as_ref().map(|r| r.id.as_str()), "dump-unparsable"))? else { continue };
        let Some(repo) = current.as_mut() else { return Err(failed()) };
        match key {
            "enabled" => {
                if repo.saw_enabled {
                    return Err(failure(Some(&repo.id), "dump-unparsable"));
                }
                repo.saw_enabled = true;
                // dnf5 prints `enabled =` when the repo file omits the key.
                // The package manager treats that as enabled, so an empty value
                // must be checked. A blank value is not a disabled repository.
                repo.enabled = parse_enabled(value).map_err(|_| failure(Some(&repo.id), "dump-unparsable"))?;
            }
            "gpgkey" => {
                if repo.saw_gpgkey {
                    return Err(failure(Some(&repo.id), "dump-unparsable"));
                }
                repo.saw_gpgkey = true;
                repo.keys = split_key_urls(value).map_err(|err| failure(Some(&repo.id), if err.message.ends_with("too-many-keys") { "too-many-keys" } else { "dump-unparsable" }))?;
            }
            _ => {}
        }
    }
    if let Some(repo) = current.take() {
        repos.push(repo);
    }
    if !saw_header {
        return Err(failed());
    }
    Ok(repos)
}

fn parse_header(line: &str) -> Result<Option<String>, TrustError> {
    if !line.starts_with("========") {
        return Ok(None);
    }
    let Some(rest) = line.strip_prefix("======== \"") else { return Err(failed()) };
    let Some((id, tail)) = rest.split_once('"') else { return Err(failed()) };
    if tail != " repository configuration: ========" || !valid_repo_id(id) {
        return Err(failed());
    }
    Ok(Some(id.to_owned()))
}

fn valid_repo_id(id: &str) -> bool {
    (1..=255).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn assignment(line: &str) -> Result<Option<(&str, &str)>, TrustError> {
    if let Some((key, value)) = line.split_once('=') {
        let key = key.trim();
        if !valid_option(key) {
            return Err(failed());
        }
        return Ok(Some((key, value.trim())));
    }
    if valid_option(line) {
        return Ok(None);
    }
    Err(failed())
}

fn valid_option(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn parse_enabled(value: &str) -> Result<bool, TrustError> {
    match value {
        "" | "1" | "true" | "yes" | "True" | "Yes" | "TRUE" | "YES" => Ok(true),
        "0" | "false" | "no" | "False" | "No" | "FALSE" | "NO" => Ok(false),
        _ => Err(failed()),
    }
}

fn split_key_urls(value: &str) -> Result<Vec<String>, TrustError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut urls = Vec::new();
    for part in value.split(|c: char| c.is_whitespace() || c == ',') {
        if part.is_empty() {
            continue;
        }
        if urls.iter().any(|url: &String| url == part) { return Err(failed()); }
        if urls.len() >= MAX_KEYS { return Err(failure(None, "too-many-keys")); }
        urls.push(part.to_owned());
    }
    Ok(urls)
}

fn lexical_key_path(url: &str) -> Option<String> {
    let rest = url.strip_prefix("file:///")?;
    if rest.is_empty()
        || url.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20 || b == b'%' || b == b'\\' || b == b'$' || b == b'?' || b == b'#' || b == b'@')
    {
        return None;
    }
    let path = format!("/{rest}");
    is_key_file(&path).then_some(path)
}

fn is_key_file(path: &str) -> bool {
    if path.len() > 4096 { return false; }
    let Some(name) = path.strip_prefix(KEY_PREFIX) else { return false };
    if name.is_empty() || name.ends_with('/') { return false; }
    name.split('/').all(component_ok)
}

fn component_ok(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && component.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn metadata_trusted(mode: u32, uid: u32, len: u64, is_file: bool) -> bool {
    is_file && uid == 0 && mode & 0o022 == 0 && (1..=MAX_KEY_BYTES).contains(&len)
}

fn canonicalize_key(path: &str) -> Result<String, ()> {
    if !is_key_file(path) {
        return Err(());
    }
    let canon = std::fs::canonicalize(Path::new(path)).map_err(|_| ())?;
    let text = canon.to_str().ok_or(())?;
    if !is_key_file(text) {
        return Err(());
    }
    let meta = std::fs::metadata(&canon).map_err(|_| ())?;
    if !metadata_trusted(meta.mode(), meta.uid(), meta.len(), meta.is_file()) {
        return Err(());
    }
    Ok(text.to_owned())
}

fn primary_fingerprints(bytes: &[u8]) -> Result<Vec<String>, TrustError> {
    if bytes.is_empty() || bytes.len() > MAX_OUTPUT || bytes.contains(&0) {
        return Err(failed());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| failed())?;
    if !text.ends_with('\n') { return Err(failed()); }
    let mut out = Vec::new();
    // Every primary and subkey must have exactly one fingerprint record.
    let mut pending: Option<bool> = None; // true for a primary key
    let mut seen_key = false;
    for line in text.lines() {
        if line.is_empty() { continue; }
        let tag = line.split(':').next().unwrap_or("");
        match tag {
            "pub" | "sub" => {
                if pending.is_some() || (tag == "sub" && !seen_key) || line.split(':').count() < 10 { return Err(failed()); }
                if tag == "pub" { seen_key = true; }
                pending = Some(tag == "pub");
            }
            "fpr" => {
                let primary = pending.take().ok_or_else(failed)?;
                let fingerprint = fingerprint_field(line)?;
                if primary {
                    if out.contains(&fingerprint) || out.len() >= MAX_KEYS { return Err(failed()); }
                    out.push(fingerprint);
                }
            }
            _ if pending.is_some() => return Err(failed()),
            _ => {}
        }
    }
    if pending.is_some() || out.is_empty() { return Err(failed()); }
    Ok(out)
}

fn fingerprint_field(line: &str) -> Result<String, TrustError> {
    let mut parts = line.split(':');
    let fingerprint = parts.nth(9).ok_or_else(failed)?;
    let fingerprint = fingerprint.to_ascii_lowercase();
    if is_fingerprint(&fingerprint) { Ok(fingerprint) } else { Err(failed()) }
}

fn is_fingerprint(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn trusted_fingerprints(bytes: &[u8]) -> Result<BTreeSet<String>, TrustError> {
    if bytes.len() > MAX_OUTPUT || bytes.contains(&0) {
        return Err(failed());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| failed())?;
    if !text.is_empty() && !text.ends_with('\n') { return Err(failed()); }
    let mut trusted = BTreeSet::new();
    for line in text.lines() {
        let Some(token) = line.split_whitespace().next() else { continue };
        let fingerprint = token.to_ascii_lowercase();
        if !is_fingerprint(&fingerprint) || !trusted.insert(fingerprint) { return Err(failed()); }
    }
    Ok(trusted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const PRIMARY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SUBKEY: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const OTHER: &str = "cccccccccccccccccccccccccccccccccccccccc";
    const KEY_PATH: &str = "/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora";

    fn gpg_block(primary: &str, subkey: &str) -> String {
        format!(
            "pub:-:4096:1:{primary}:1700000000:::-:::scESC::::::23::0:\n\
             fpr:::::::::{primary}:\n\
             uid:-::::1700000000::ABCDEF::::Fedora <fedora@example.invalid>::::::::::0:\n\
             sub:-:4096:1:{subkey}:1700000000::::::scESC::::::23:\n\
             fpr:::::::::{subkey}:\n"
        )
    }

    fn dump_repo(id: &str, enabled: &str, gpgkey: &str) -> String {
        format!("======== \"{id}\" repository configuration: ========\nenabled = {enabled}\ngpgkey = {gpgkey}\npassword = dump-should-not-leak\n")
    }

    struct Script {
        calls: RefCell<Vec<(String, Vec<String>)>>,
        dump: Vec<u8>,
        gpg: Vec<u8>,
        rpmkeys: Vec<u8>,
        fail: Option<&'static str>,
    }

    impl Script {
        fn new(dump: &str, gpg: &str, rpmkeys: &str) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                dump: dump.as_bytes().to_vec(),
                gpg: gpg.as_bytes().to_vec(),
                rpmkeys: rpmkeys.as_bytes().to_vec(),
                fail: None,
            }
        }

        fn run(&self, prog: &str, args: &[&str]) -> Result<Vec<u8>, ()> {
            self.calls.borrow_mut().push((prog.to_owned(), args.iter().copied().map(str::to_owned).collect()));
            if self.fail == Some(prog) {
                return Err(());
            }
            if prog == DNF5 {
                Ok(self.dump.clone())
            } else if prog == GPG {
                Ok(self.gpg.clone())
            } else if prog == RPMKEYS {
                Ok(self.rpmkeys.clone())
            } else {
                Err(())
            }
        }
    }

    fn identity(path: &str) -> Result<String, ()> {
        Ok(path.to_owned())
    }

    fn assess(script: &Script) -> Result<(), TrustError> {
        let parent = tempfile::tempdir().unwrap();
        ensure_trusted_with_home(|prog, args| script.run(prog, args), identity, || create_keyhome_in(parent.path()))
    }

    fn programs(script: &Script) -> Vec<String> {
        script.calls.borrow().iter().map(|(prog, _)| prog.clone()).collect()
    }

    #[test]
    fn present_primary_is_trusted_and_subkey_is_not_required() {
        let gpg = gpg_block(&PRIMARY.to_ascii_uppercase(), &SUBKEY.to_ascii_uppercase());
        let script = Script::new(
            &dump_repo("fedora", "1", &format!("file://{KEY_PATH}")),
            &gpg,
            &format!("{PRIMARY} gpg(Fedora)\n"),
        );
        assert!(assess(&script).is_ok());
        let calls = script.calls.borrow();
        assert_eq!(calls[0].0, DNF5);
        assert_eq!(calls[0].1, vec!["--assumeno", DUMP_ARG]);
        assert_eq!(calls[1].1[0..2], ["--batch", "--homedir"]);
        assert!(!Path::new(&calls[1].1[2]).exists());
        assert_eq!(calls[1].1[3..], ["--no-options", "--no-default-keyring", "--show-keys", "--with-colons", "--", KEY_PATH]);
        assert_eq!(calls[2].0, RPMKEYS);
        assert_eq!(calls[2].1, vec!["--list"]);
        assert!(calls.iter().all(|(_, args)| args.iter().all(|arg| !arg.to_ascii_lowercase().contains("import"))));
        assert!(calls.iter().all(|(prog, args)| prog.starts_with('/') && args.iter().all(|arg| arg != "-c" && arg != "sh" && arg != "/bin/sh")));
    }

    #[test]
    fn incomplete_and_malformed_key_sets_fail_closed() {
        let valid = gpg_block(PRIMARY, SUBKEY);
        for bad in [
            format!("{valid}pub:-:4096:1:ABCD:1700000000:::-:::scESC::::::23::0:\n"),
            format!("{valid}fpr:::::::::{PRIMARY}:\n"),
            format!("pub:-:4096:1:ABCD:1700000000:::-:::scESC::::::23::0:\nfpr:::::::::bad:\n"),
            format!("{}fpr:::::::::{PRIMARY}:\n", gpg_block(PRIMARY, SUBKEY)),
            valid.trim_end().to_owned(),
        ] {
            let script = Script::new(&dump_repo("fedora", "1", &format!("file://{KEY_PATH}")), &bad, &format!("{PRIMARY}\n"));
            assert_eq!(assess(&script).unwrap_err().message, format!("{CHECK_FAILED}: fedora gpg-output-unparsable"));
            assert!(!programs(&script).contains(&RPMKEYS.to_owned()));
        }
        for bad in [format!("{PRIMARY}\nbad\n"), PRIMARY.to_owned(), format!("{PRIMARY}\n{PRIMARY}\n")] {
            let script = Script::new(&dump_repo("fedora", "1", &format!("file://{KEY_PATH}")), &valid, &bad);
            assert_eq!(assess(&script).unwrap_err().message, format!("{CHECK_FAILED}: - rpmkeys-output-unparsable"));
        }
    }

    #[test]
    fn missing_fingerprint_names_the_repo_and_does_not_import() {
        let script = Script::new(
            &dump_repo("fedora", "1", &format!("file://{KEY_PATH}")),
            &gpg_block(&PRIMARY.to_ascii_uppercase(), &SUBKEY.to_ascii_uppercase()),
            "",
        );
        let err = assess(&script).unwrap_err();
        assert_eq!(err.message, untrusted_message("fedora", PRIMARY));
        assert!(!err.message.contains("dump-should-not-leak"));
        assert!(script.calls.borrow().iter().all(|(_, args)| args.iter().all(|arg| !arg.to_ascii_lowercase().contains("import"))));
    }

    #[test]
    fn second_primary_missing_is_the_one_reported() {
        let gpg = format!(
            "{}\n{}",
            gpg_block(&PRIMARY.to_ascii_uppercase(), &SUBKEY.to_ascii_uppercase()),
            gpg_block(&OTHER.to_ascii_uppercase(), &SUBKEY.to_ascii_uppercase())
        );
        let script = Script::new(&dump_repo("fedora", "", &format!("file://{KEY_PATH}")), &gpg, &format!("{PRIMARY}\n"));
        let err = assess(&script).unwrap_err();
        assert_eq!(err.message, untrusted_message("fedora", OTHER));
    }

    #[test]
    fn non_file_url_refuses_without_gpg() {
        for url in [
            "https://example.invalid/key",
            "http://example.invalid/key",
            "file://localhost/etc/pki/rpm-gpg/KEY",
            "file:///etc/pki/rpm-gpg/../shadow",
            "file:///etc/pki/rpm-gpg",
            "file:///usr/share/distribution-gpg-keys/key",
            "file:///etc/pki/rpm-gpg/bad%2ekey",
            "file:///etc/pki/rpm-gpg/bad key",
        ] {
            let script = Script::new(&dump_repo("fedora", "1", url), "", "");
            let err = assess(&script).unwrap_err();
            assert_eq!(err.message, format!("{CHECK_FAILED}: fedora key-file-untrusted"), "{url}");
            assert_eq!(programs(&script), vec![DNF5.to_owned()], "{url}");
        }
    }

    #[test]
    fn transaction_enabled_repo_is_checked() {
        let selection = vec!["--repo=origin".to_owned()];
        let mut calls = Vec::new();
        let result = ensure_trusted_for(|program, args| {
            calls.push((program, args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()));
            if program != DNF5 { return Err(()); }
            let enabled = if args.contains(&"--repo=origin") { "1" } else { "0" };
            Ok(dump_repo("origin", enabled, "https://example.invalid/key").into_bytes())
        }, &selection);
        assert_eq!(result.unwrap_err().message, format!("{CHECK_FAILED}: origin key-file-untrusted"));
        assert_eq!(calls[0].1, vec!["--assumeno", "--repo=origin", DUMP_ARG]);
        assert_eq!(calls.len(), 1);
    }

    #[test]
    fn disabled_repo_is_ignored_even_with_a_remote_key() {
        let dump = format!(
            "{}{}",
            dump_repo("copr:copr.fedorainfracloud.org:example:Name", "0", "https://example.invalid/key"),
            dump_repo("off", "false", "file:///usr/share/distribution-gpg-keys/key")
        );
        let script = Script::new(&dump, "should-not-run", "should-not-run");
        assert!(assess(&script).is_ok());
        assert_eq!(programs(&script), vec![DNF5.to_owned()]);
    }

    #[test]
    fn parse_errors_fail_closed_before_gpg() {
        let samples = [
            "",
            "not a dump\n",
            &format!("{}\n{}", dump_repo("fedora", "1", &format!("file://{KEY_PATH}")), dump_repo("fedora", "1", &format!("file://{KEY_PATH}"))),
            &dump_repo("fedora", "maybe", &format!("file://{KEY_PATH}")),
            "======== \"bad id\" repository configuration: ========\nenabled = 1\ngpgkey = file:///etc/pki/rpm-gpg/KEY\n",
            "======== \"fedora\" repository configuration: ========\nenabled = 1\ngpgkey = file:///etc/pki/rpm-gpg/KEY\ngpgkey = file:///etc/pki/rpm-gpg/OTHER\n",
            "enabled = 1\ngpgkey = file:///etc/pki/rpm-gpg/KEY\n",
        ];
        for sample in samples {
            let script = Script::new(sample, "gpg", "rpm");
            let err = assess(&script).unwrap_err();
            assert!(err.message.starts_with(&format!("{CHECK_FAILED}: ")), "{sample:?}");
            assert!(err.message.ends_with("dump-unparsable"), "{sample:?}");
            assert!(!err.message.contains("dump-should-not-leak"));
            assert_eq!(programs(&script), vec![DNF5.to_owned()], "{sample:?}");
        }
    }

    #[test]
    fn dump_or_gpg_failure_fails_closed() {
        let mut script = Script::new(&dump_repo("fedora", "1", &format!("file://{KEY_PATH}")), &gpg_block(PRIMARY, SUBKEY), PRIMARY);
        script.fail = Some(DNF5);
        assert_eq!(assess(&script).unwrap_err().message, format!("{CHECK_FAILED}: - dump-failed"));
        script.fail = Some(GPG);
        assert_eq!(assess(&script).unwrap_err().message, format!("{CHECK_FAILED}: fedora gpg-failed"));
    }

    #[test]
    fn resolved_path_outside_the_key_directory_fails_closed() {
        let script = Script::new(&dump_repo("fedora", "1", &format!("file://{KEY_PATH}")), "", "");
        let err = ensure_trusted_resolved(|prog, args| script.run(prog, args), |_| Ok("/tmp/outside".into())).unwrap_err();
        assert_eq!(err.message, format!("{CHECK_FAILED}: fedora key-file-untrusted"));
        assert_eq!(programs(&script), vec![DNF5.to_owned()]);
    }

    #[test]
    fn metadata_rule_rejects_writable_or_non_root_keys() {
        assert!(metadata_trusted(0o644, 0, 32, true));
        assert!(!metadata_trusted(0o666, 0, 32, true));
        assert!(!metadata_trusted(0o644, 1, 32, true));
        assert!(!metadata_trusted(0o644, 0, 0, true));
        assert!(!metadata_trusted(0o644, 0, 32, false));
    }

    #[test]
    fn canonicalize_rejects_missing_and_escaped_paths() {
        assert!(canonicalize_key("/etc/pki/rpm-gpg/no-such-avalonos-key").is_err());
        assert!(canonicalize_key("/tmp").is_err());
    }
    #[test]
    fn private_home_exists_for_gpg_and_is_removed_on_success_and_failure() {
        for fail_gpg in [false, true] {
            let parent = tempfile::tempdir().unwrap();
            let mut script = Script::new(&dump_repo("fedora", "1", &format!("file://{KEY_PATH}")), &gpg_block(PRIMARY, SUBKEY), &format!("{PRIMARY}\n"));
            if fail_gpg { script.fail = Some(GPG); }
            let seen = RefCell::new(None::<PathBuf>);
            let result = ensure_trusted_with_home(|prog, args| {
                if prog == GPG {
                    let home = PathBuf::from(args[2]);
                    let meta = std::fs::symlink_metadata(&home).unwrap();
                    assert!(meta.is_dir());
                    assert_eq!(meta.mode() & 0o7777, 0o700);
                    assert_eq!(meta.uid(), nix::unistd::geteuid().as_raw());
                    *seen.borrow_mut() = Some(home);
                }
                script.run(prog, args)
            }, identity, || create_keyhome_in(parent.path()));
            assert_eq!(result.is_err(), fail_gpg);
            assert!(!seen.borrow().as_ref().unwrap().exists());
        }
    }

    #[test]
    fn fixed_failure_reasons_are_reported_without_untrusted_text() {
        let dump = dump_repo("fedora", "1", &format!("file://{KEY_PATH}"));
        let valid = gpg_block(PRIMARY, SUBKEY);
        let rpm = format!("{PRIMARY}\n");
        let parent = tempfile::tempdir().unwrap();
        let cases = [
            ("dump-failed", "-"), ("dump-unparsable", "-"), ("no-gpgkey", "fedora"),
            ("key-path-unresolved", "fedora"), ("key-file-untrusted", "fedora"),
            ("too-many-keys", "fedora"), ("keyhome-failed", "fedora"),
            ("gpg-failed", "fedora"), ("gpg-output-unparsable", "fedora"),
            ("rpmkeys-failed", "-"), ("rpmkeys-output-unparsable", "-"),
        ];
        for (reason, repo) in cases {
            let too_many = (0..=MAX_KEYS).map(|i| format!("file:///etc/pki/rpm-gpg/KEY{i}")).collect::<Vec<_>>().join(" ");
            let input = match reason {
                "dump-unparsable" => "invalid dump".to_owned(),
                "no-gpgkey" => dump_repo("fedora", "1", ""),
                "key-file-untrusted" => dump_repo("fedora", "1", "https://example.invalid/key"),
                "too-many-keys" => dump_repo("fedora", "1", &too_many),
                _ => dump.clone(),
            };
            let mut script = Script::new(&input, if reason == "gpg-output-unparsable" { "bad" } else { &valid }, if reason == "rpmkeys-output-unparsable" { "bad" } else { &rpm });
            script.fail = match reason { "dump-failed" => Some(DNF5), "gpg-failed" => Some(GPG), "rpmkeys-failed" => Some(RPMKEYS), _ => None };
            let result = ensure_trusted_with_home(|prog, args| script.run(prog, args), |path| {
                if reason == "key-path-unresolved" { Err(()) } else { identity(path) }
            }, || if reason == "keyhome-failed" { Err(()) } else { create_keyhome_in(parent.path()) });
            assert_eq!(result.unwrap_err().message, format!("{CHECK_FAILED}: {repo} {reason}"));
            if reason == "keyhome-failed" { assert!(!programs(&script).contains(&GPG.to_owned())); }
        }
    }

    #[test]
    fn real_gpg_reads_public_fixture_with_private_home() {
        if !Path::new(GPG).exists() { return; }
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/RPM-GPG-KEY-fedora-44-x86_64");
        assert!(fixture.is_file(), "missing public GPG key fixture: {}", fixture.display());
        let home = create_keyhome().unwrap();
        let output = std::process::Command::new(GPG)
            .env_clear()
            .args(["--batch", "--homedir"]).arg(&home.0)
            .args(["--no-options", "--no-default-keyring", "--show-keys", "--with-colons", "--"])
            .arg(&fixture).output().unwrap();
        assert!(
            output.status.success(),
            "gpg --show-keys failed for {} ({}): {}",
            fixture.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr),
        );
        let fingerprints = primary_fingerprints(&output.stdout).unwrap();
        assert!(!fingerprints.is_empty());
    }

}
