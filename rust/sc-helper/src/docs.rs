use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Output;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use serde::Deserialize;
use crate::core::{self, CoreError, Runner};

const CONFIG: &str = "/etc/dnf/libdnf5.conf.d/60-avalonos-docs.conf";
const TEMPLATE: &[u8] = b"# Written by the AvalonOS Software Center. Delete to return to the packaged default.\n[main]\ntsflags=\n";
const HISTORY: &str = "var/lib/avalonos/software-center/history.jsonl";
const TIMEOUT: Duration = Duration::from_secs(1800);

#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct Restore { nevras: Vec<String> }
#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct Undo { history_id: String }
#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct DefaultRequest { always: bool }
#[derive(Deserialize)] #[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Clone, serde::Serialize, Deserialize)] #[serde(deny_unknown_fields)]
struct Package { nevra: String, repo: String }

// Allows the shared generic scanner to use a trait object.
struct RunnerRef<'a>(&'a dyn Runner);
impl Runner for RunnerRef<'_> {
    fn run(&self, p: &'static str, a: &[String], i: Option<&[u8]>, t: Duration) -> Result<Output, CoreError> { self.0.run(p, a, i, t) }
}
fn run(runner: &dyn Runner, program: &'static str, args: Vec<String>) -> Result<Output, CoreError> {
    runner.run(program, &args, None, TIMEOUT)
}
fn require_trusted(runner: &dyn Runner, selection: &[String]) -> Result<(), CoreError> {
    sc_helper::repo_keys::ensure_trusted_for(|prog, args| {
        let owned: Vec<String> = args.iter().copied().map(str::to_owned).collect();
        let out = runner.run(prog, &owned, None, Duration::from_secs(120)).map_err(|_| ())?;
        if !out.status.success() { return Err(()); }
        Ok(out.stdout)
    }, selection).map_err(|error| CoreError::Untrusted(error.message))
}
fn dnf(runner: &dyn Runner, extra: &[String]) -> Result<Output, CoreError> {
    let mode = if extra.iter().any(|a| a == "repoquery") { Some("--assumeno") } else if extra.iter().any(|a| a == "--assumeno") { None } else { Some("-y") };
    let mut args = vec!["--setopt=avalonos.skip_if_unavailable=0".into(), "--setopt=sslverify=1".into()];
    if mode == Some("-y") {
        let mut selection = args.clone();
        selection.extend(sc_helper::repository_arguments(extra).map_err(CoreError::Invalid)?);
        let refresh = sc_helper::metadata_refresh_args(&selection);
        let out = run(runner, core::DNF5, refresh)?;
        if !sc_helper::metadata_refresh_ok(&out) { return Err(CoreError::Invalid("repository metadata refresh refused")); }
        args.push("--setopt=metadata_expire=never".into());
        args.push("--setopt=cacheonly=metadata".into());
    }
    if let Some(mode) = mode { args.push(mode.into()); }
    args.extend_from_slice(extra);
    let output = run(runner, core::DNF5, args)?;
    if sc_helper::avalonos_repo_failed(&output.stdout, &output.stderr) { return Err(CoreError::Invalid("avalonos repository failed")); }
    Ok(output)
}
fn dnf_trusted(runner: &dyn Runner, extra: &[String]) -> Result<Output, CoreError> {
    let mut selection = vec!["--setopt=avalonos.skip_if_unavailable=0".into(), "--setopt=sslverify=1".into()];
    selection.extend(sc_helper::repository_arguments(extra).map_err(CoreError::Invalid)?);
    require_trusted(runner, &selection)?;
    dnf(runner, extra)
}
fn success(output: Output) -> Result<Output, CoreError> {
    if output.status.success() { Ok(output) } else { Err(CoreError::Invalid("command failed")) }
}
fn single_line(output: Output) -> Result<String, CoreError> {
    let text = String::from_utf8(output.stdout).map_err(|_| CoreError::Invalid("invalid command output"))?;
    let mut lines = text.lines();
    let line = lines.next().ok_or(CoreError::Invalid("missing command output"))?;
    if lines.next().is_some() || line.is_empty() || line.len() > 255 { return Err(CoreError::Invalid("invalid command output")); }
    Ok(line.to_owned())
}
fn repo_valid(repo: &str) -> bool {
    !repo.is_empty() && repo.len() <= 255 && repo.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) && !repo.starts_with('-')
}
fn inspect(runner: &dyn Runner, nevra: &str) -> Result<(String, String), CoreError> {
    let args = vec!["-q".into(), "--qf".into(), "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n%{NAME}\n%{EPOCHNUM}\n".into(), "--".into(), nevra.into()];
    let output = success(run(runner, core::RPM, args)?)?;
    let text = std::str::from_utf8(&output.stdout).map_err(|_| CoreError::Invalid("invalid rpm output"))?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 4 || (nevra != lines[1] && !(lines[3] == "0" && nevra == lines[0])) || !sc_helper::valid_names(&[lines[2].to_owned()]) { return Err(CoreError::Invalid("package is not an exact installed NEVRA")); }
    let output = success(dnf(runner, &["repoquery".into(), "--installed".into(), "--queryformat".into(), "%{from_repo}".into(), "--".into(), nevra.into()])?)?;
    let repo = single_line(output)?;
    if !repo_valid(&repo) { return Err(CoreError::Invalid("invalid origin repository")); }
    Ok((lines[2].to_owned(), repo))
}
fn replace_check(runner: &dyn Runner, name: &str, repo: &str) -> Result<(), CoreError> {
    if !repo.starts_with("avalonos-sc-") { return Ok(()); }
    let out = success(dnf(runner, &["repoquery".into(), "--available".into(), "--queryformat".into(), "%{name}\t%{repo_id}".into(), "--".into(), name.into()])?)?;
    let text = std::str::from_utf8(&out.stdout).map_err(|_| CoreError::Invalid("invalid repository output"))?;
    for line in text.lines() {
        let (found, source) = line.split_once('\t').ok_or(CoreError::Invalid("invalid repository output"))?;
        if found != name || !repo_valid(source) { return Err(CoreError::Invalid("invalid repository output")); }
        if source == "fedora" || source == "updates" || source == "avalonos" || source.starts_with("rpmfusion-") { return Err(CoreError::Invalid("added source would replace a system package")); }
    }
    Ok(())
}
fn history_read(root: &Path, id: &str) -> Result<Vec<Package>, CoreError> {
    if id.is_empty() || id.len() > 80 || !id.bytes().all(|b| b.is_ascii_digit() || b == b'-') { return Err(CoreError::Invalid("invalid history id")); }
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(root.join(HISTORY))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o077 != 0 { return Err(CoreError::Invalid("unsafe history")); }
    let mut bytes = Vec::new(); file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 8 * 1024 * 1024 { return Err(CoreError::Invalid("history too large")); }
    let mut found = None;
    for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let value: serde_json::Value = serde_json::from_slice(line)?;
        if value.get("id").and_then(|v| v.as_str()) == Some(id) && value.get("verb").and_then(|v| v.as_str()) == Some("docs-restore") {
            if found.is_some() { return Err(CoreError::Invalid("duplicate history id")); }
            let packages: Vec<Package> = serde_json::from_value(value.get("packages").cloned().ok_or(CoreError::Invalid("missing packages"))?)?;
            if !sc_helper::valid_names(&packages.iter().map(|p| p.nevra.clone()).collect::<Vec<_>>()) || packages.iter().any(|p| !repo_valid(&p.repo)) { return Err(CoreError::Invalid("invalid history")); }
            found = Some(packages);
        }
    }
    found.ok_or(CoreError::Invalid("history id not found"))
}
fn config_read(root: &Path) -> Result<Option<(Vec<u8>, u32)>, CoreError> {
    let path = root.join(CONFIG.trim_start_matches('/'));
    let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path) {
        Ok(file) => file, Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None), Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != nix::unistd::geteuid().as_raw() { return Err(CoreError::Invalid("unsafe config")); }
    let mut bytes = Vec::new(); file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 8 * 1024 * 1024 { return Err(CoreError::Invalid("config too large")); }
    Ok(Some((bytes, meta.mode() & 0o777)))
}
fn set_default(root: &Path, runner: &dyn Runner, always: bool) -> Result<(), CoreError> {
    let path = Path::new(CONFIG);
    if always { return core::write_then_scan(root, &RunnerRef(runner), path, TEMPLATE); }
    let old = config_read(root)?;
    if let Some((ref bytes, mode)) = old {
        let target = root.join(CONFIG.trim_start_matches('/'));
        fs::remove_file(&target)?;
        let scan = File::open(target.parent().ok_or(CoreError::Invalid("missing parent"))?)
            .and_then(|dir| dir.sync_all()).map_err(CoreError::from)
            .and_then(|_| run(runner, core::SCAN, vec![])).and_then(success);
        if let Err(error) = scan {
            core::write_config_atomic(root, path, bytes, mode)?;
            return Err(error);
        }
    } else { success(run(runner, core::SCAN, vec![])?)?; }
    Ok(())
}
fn perform(root: &Path, runner: &dyn Runner, verb: &str, request: serde_json::Value, uid: u32) -> Result<serde_json::Value, CoreError> {
    match verb {
        "docs-state" => { let _: Empty = serde_json::from_value(request)?; return match config_read(root)? { None => Ok(serde_json::json!({"enabled":false})), Some((data, _)) if data == TEMPLATE => Ok(serde_json::json!({"enabled":true})), _ => Err(CoreError::Invalid("unrecognized docs configuration")) }; }
        "docs-default" => { let req: DefaultRequest = serde_json::from_value(request)?; set_default(root, runner, req.always)?; core::history_append(root, &serde_json::json!({"verb":verb,"uid":uid,"always":req.always,"result":"ok"})).map_err(|_| CoreError::HistoryFailed)?; return Ok(serde_json::json!({"always":req.always})); }
        "repair-dnf-config" => { let _: Empty = serde_json::from_value(request)?; success(dnf_trusted(runner, &["reinstall".into(), "--".into(), "avalonos-dnf-config".into()])?)?; success(run(runner, core::SCAN, vec![])?)?; core::history_append(root, &serde_json::json!({"verb":verb,"uid":uid,"result":"ok"})).map_err(|_| CoreError::HistoryFailed)?; return Ok(serde_json::json!({})); }
        _ => ()
    }
    let (names, recorded) = if verb == "docs-restore" {
        let req: Restore = serde_json::from_value(request)?;
        if !sc_helper::valid_names(&req.nevras) { return Err(CoreError::Invalid("invalid package names")); }
        (req.nevras, None)
    } else if verb == "docs-undo" {
        let req: Undo = serde_json::from_value(request)?;
        let packages = history_read(root, &req.history_id)?;
        (packages.iter().map(|p| p.nevra.clone()).collect(), Some(packages))
    } else { return Err(CoreError::Invalid("invalid verb")); };
    let mut packages = Vec::new();
    for (index, nevra) in names.iter().enumerate() {
        let (name, repo) = inspect(runner, nevra)?;
        if let Some(ref previous) = recorded { if previous[index].repo != repo { return Err(CoreError::Invalid("origin changed")); } }
        replace_check(runner, &name, &repo)?;
        packages.push(Package { nevra: nevra.clone(), repo });
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| CoreError::Invalid("clock error"))?;
    let id = format!("{}-{}-{}", now.as_secs(), now.subsec_nanos(), std::process::id());
    let mut completed = Vec::new();
    for package in &packages {
        core::progress("Reinstalling package documentation");
        let flag = if verb == "docs-restore" { "--setopt=tsflags=" } else { "--setopt=tsflags=nodocs" };
        let result = dnf_trusted(runner, &[flag.into(), format!("--repo={}", package.repo), "reinstall".into(), "--".into(), package.nevra.clone()]).and_then(success)
            .and_then(|_| inspect(runner, &package.nevra)).and_then(|(_, repo)| if repo == package.repo { Ok(()) } else { Err(CoreError::Invalid("origin changed")) });
        if result.is_ok() { completed.push(package.clone()); }
        let entry = serde_json::json!({"id":id,"verb":verb,"uid":uid,"packages":completed,"result":if result.is_ok() {"ok"} else {"failed"}});
        if result.is_err() { core::history_append(root, &entry).map_err(|_| CoreError::HistoryFailed)?; return Err(CoreError::Invalid("reinstall failed or origin changed")); }
    }
    core::history_append(root, &serde_json::json!({"id":id,"verb":verb,"uid":uid,"packages":completed,"result":"ok"})).map_err(|_| CoreError::HistoryFailed)?;
    Ok(serde_json::json!({"history_id":id,"packages":completed}))
}
pub fn dispatch(root: &Path, runner: &dyn Runner, verb: &str, request: serde_json::Value, uid: u32) -> (i32, serde_json::Value) {
    match perform(root, runner, verb, request, uid) {
        Ok(detail) => (core::EXIT_OK, detail),
        Err(CoreError::HistoryFailed) => (core::EXIT_FAIL, serde_json::json!({"code":"history-failed", "message":"Operation completed but history could not be saved"})),
        Err(CoreError::Json(_)) => (core::EXIT_INVALID, serde_json::json!({"message":"Invalid request schema"})),
        Err(CoreError::Invalid(message)) => (core::EXIT_FAIL, serde_json::json!({"message":message})),
        Err(CoreError::Untrusted(message)) => (core::EXIT_FAIL, serde_json::json!({"message":message})),
        Err(CoreError::ScanFailed(_)) => (core::EXIT_FAIL, serde_json::json!({"message":"Configuration scan failed; previous configuration restored"})),
        Err(_) => (core::EXIT_FAIL, serde_json::json!({"message":"Operation failed"})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn refresh_precedes_each_transaction_and_refusal_stops_it() {
        struct Guard { calls: std::cell::RefCell<Vec<Vec<String>>>, refuse: bool }
        impl Runner for Guard {
            fn run(&self, _: &'static str, a: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, core::CoreError> {
                use std::os::unix::process::ExitStatusExt;
                assert!(a.iter().any(|v| v == "--setopt=avalonos.skip_if_unavailable=0"), "missing override: {a:?}");
                self.calls.borrow_mut().push(a.to_vec());
                Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout: vec![], stderr: if self.refuse { b"Failed to download metadata for repository fedora".to_vec() } else { vec![] } })
            }
        }
        for refuse in [false, true] {
            let guard = Guard { calls: std::cell::RefCell::new(vec![]), refuse };
            assert_eq!(dnf(&guard, &["reinstall".into(), "pkg".into()]).is_err(), refuse);
            let calls = guard.calls.borrow();
            assert_eq!(calls[0], sc_helper::METADATA_REFRESH.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>());
            assert_eq!(calls.len(), if refuse { 1 } else { 2 });
            if !refuse { assert!(calls[1].contains(&"--setopt=metadata_expire=never".to_owned())); assert!(calls[1].contains(&"-y".to_owned())); }
        }
    }
    #[test] fn read_only_dnf_arguments_refuse_prompts() {
        struct Capture(std::cell::RefCell<Vec<String>>);
        impl Runner for Capture {
            fn run(&self, _: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<std::process::Output, core::CoreError> {
                use std::os::unix::process::ExitStatusExt;
                assert!(args.iter().any(|v| v == "--setopt=avalonos.skip_if_unavailable=0"), "missing override: {args:?}");
                *self.0.borrow_mut() = args.to_vec();
                Ok(std::process::Output { status: std::process::ExitStatus::from_raw(0), stdout: vec![], stderr: vec![] })
            }
        }
        let capture = Capture(std::cell::RefCell::new(Vec::new()));
        for (command, expected_mode) in [("repoquery", "--assumeno"), ("install", "-y"), ("remove", "-y"), ("upgrade", "-y"), ("reinstall", "-y"), ("downgrade", "-y")] {
            dnf(&capture, &[command.into()]).unwrap();
            assert!(capture.0.borrow().iter().any(|a| a == expected_mode));
        }
    }
    #[test] fn avalonos_repository_text_fails_even_when_dnf_exits_zero() {
        struct Script { stderr: &'static [u8] }
        impl Runner for Script {
            fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, core::CoreError> {
                use std::os::unix::process::ExitStatusExt;
                Ok(Output { status: std::process::ExitStatus::from_raw(0), stdout: vec![], stderr: self.stderr.to_vec() })
            }
        }
        let failed = dnf(&Script { stderr: b"Failed to download metadata (baseurl: \"file:///tmp/no-such\") for repository \"avalonos\": Cannot download repomd.xml\n" }, &["repoquery".into()]).unwrap_err();
        assert!(matches!(failed, CoreError::Invalid("avalonos repository failed")));
        assert!(dnf(&Script { stderr: b"Skipping repositories: avalonos-testing, rpmfusion-free\n" }, &["repoquery".into()]).is_ok());
    }

    use std::cell::RefCell;
    use std::os::unix::process::ExitStatusExt;
    struct Fake { calls: RefCell<Vec<(&'static str, Vec<String>)>>, scan_code: i32, repo_after: bool }
    impl Fake { fn new() -> Self { Self { calls: RefCell::new(Vec::new()), scan_code: 0, repo_after: false } } }
    impl Runner for Fake {
        fn run(&self, program: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
            self.calls.borrow_mut().push((program, args.to_vec()));
            if args.iter().any(|a| a == sc_helper::repo_keys::DUMP_ARG) {
                return Ok(Output { status: std::process::ExitStatus::from_raw(0), stdout: sc_helper::repo_keys::BENIGN_DUMP.as_bytes().to_vec(), stderr: vec![] });
            }
            let output = if program == core::RPM { b"pkg-1-1.x86_64\npkg-0:1-1.x86_64\npkg\n0\n".to_vec() }
                else if program == core::SCAN { vec![] }
                else if args.iter().any(|a| a == "--installed") {
                    if self.repo_after && self.calls.borrow().iter().any(|(_, a)| a.iter().any(|s| s == "reinstall")) { b"other\n".to_vec() } else { b"updates\n".to_vec() }
                } else { vec![] };
            Ok(Output { status: std::process::ExitStatus::from_raw(if program == core::SCAN { self.scan_code << 8 } else { 0 }), stdout: output, stderr: vec![] })
        }
    }
    fn root() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("etc/dnf/libdnf5.conf.d")).unwrap();
        fs::create_dir_all(root.path().join("var/lib/avalonos")).unwrap();
        root
    }
    #[test] fn restore_and_undo_use_recorded_origin_and_flags() {
        let root = root(); let fake = Fake::new();
        let (code, detail) = dispatch(root.path(), &fake, "docs-restore", serde_json::json!({"nevras":["pkg-1-1.x86_64"]}), 1000);
        assert_eq!(code, core::EXIT_OK);
        let id = detail["history_id"].as_str().unwrap();
        assert_eq!(dispatch(root.path(), &fake, "docs-undo", serde_json::json!({"history_id":id}), 1000).0, core::EXIT_OK);
        let calls = fake.calls.borrow();
        let reinstalls: Vec<_> = calls.iter().filter(|(_, args)| args.iter().any(|a| a == "reinstall")).collect();
        assert_eq!(reinstalls.len(), 2);
        for (_, args) in &reinstalls { assert!(args.contains(&"--repo=updates".to_owned())); assert!(args.contains(&"--".to_owned())); assert!(args.contains(&"--setopt=sslverify=1".to_owned())); }
        assert!(reinstalls[0].1.contains(&"--setopt=tsflags=".to_owned()));
        assert!(reinstalls[1].1.contains(&"--setopt=tsflags=nodocs".to_owned()));
        for (_, transaction) in reinstalls {
            let selection = sc_helper::repository_arguments(transaction).unwrap();
            assert!(selection.contains(&"--repo=updates".to_owned()));
            let refresh = sc_helper::metadata_refresh_args(&selection);
            assert!(calls.iter().any(|(_, args)| args == &refresh));
            let mut dump = vec!["--assumeno".to_owned()];
            dump.extend(selection);
            dump.push(sc_helper::repo_keys::DUMP_ARG.to_owned());
            assert!(calls.iter().any(|(_, args)| args == &dump));
            assert!(transaction.contains(&"--setopt=cacheonly=metadata".to_owned()));
        }
    }
    #[test] fn rejects_inexact_and_changed_origin() {
        let root = root(); let fake = Fake::new();
        assert_ne!(dispatch(root.path(), &fake, "docs-restore", serde_json::json!({"nevras":["pkg"]}), 1).0, core::EXIT_OK);
        assert!(!fake.calls.borrow().iter().any(|(_, a)| a.iter().any(|s| s == "reinstall")));
        let fake = Fake { repo_after: true, ..Fake::new() };
        assert_ne!(dispatch(root.path(), &fake, "docs-restore", serde_json::json!({"nevras":["pkg-1-1.x86_64"]}), 1).0, core::EXIT_OK);
    }
    #[test] fn default_scan_failure_restores_old_content_for_write_and_delete() {
        let root = root(); let path = root.path().join(CONFIG.trim_start_matches('/'));
        fs::write(&path, b"old").unwrap();
        let fake = Fake { scan_code: 2, ..Fake::new() };
        assert!(set_default(root.path(), &fake, true).is_err()); assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(set_default(root.path(), &fake, false).is_err()); assert_eq!(fs::read(&path).unwrap(), b"old");
        let fake = Fake::new(); assert!(set_default(root.path(), &fake, false).is_ok()); assert!(!path.exists());
    }
    #[test] fn rejects_unsafe_config_symlink_and_repository_ids() {
        let root = root();
        let path = root.path().join(CONFIG.trim_start_matches('/'));
        std::os::unix::fs::symlink("/etc/passwd", &path).unwrap();
        assert!(set_default(root.path(), &Fake::new(), false).is_err());
        for repo in ["", "-bad", "bad/repo", "bad repo", "x\ny"] { assert!(!repo_valid(repo)); }
        assert!(repo_valid("avalonos-sc-example"));
    }
    #[test] fn schemas_and_repair() {
        let root = root(); let fake = Fake::new();
        assert_eq!(dispatch(root.path(), &fake, "docs-default", serde_json::json!({"always":true,"extra":1}), 1).0, core::EXIT_INVALID);
        assert_eq!(dispatch(root.path(), &fake, "repair-dnf-config", serde_json::json!({}), 1).0, core::EXIT_OK);
        let calls = fake.calls.borrow();
        let reinstall = calls.iter().position(|(_, args)| args.last().map(String::as_str) == Some("avalonos-dnf-config")).unwrap();
        let scan = calls.iter().position(|(program, _)| *program == core::SCAN).unwrap();
        assert!(calls[..reinstall].iter().any(|(_, args)| args.iter().any(|arg| arg == sc_helper::repo_keys::DUMP_ARG)));
        assert!(reinstall < scan);
    }
}
