//! Read-only operations. All executable paths and arguments are fixed here.
use std::io::{self, Read};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use nix::sys::stat::{umask, Mode};
use serde::Deserialize;

mod paths {
    pub const DNF: &str = "/usr/bin/dnf5";
    pub const FLATPAK: &str = "/usr/bin/flatpak";
    pub const DOCS: &str = "/etc/dnf/libdnf5.conf.d/60-avalonos-docs.conf";
}

const LIMIT: usize = 4 * 1024 * 1024;
const DOCS_TEMPLATE: &str = "# Written by the AvalonOS Software Center. Delete to return to the packaged default.\n[main]\ntsflags=\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

pub(crate) trait Runner {
    fn output(&self, path: &str, args: &[&str]) -> io::Result<Vec<u8>>;
    fn docs(&self) -> io::Result<Option<Vec<u8>>>;
}

static SPAWN_UMASK_LOCK: Mutex<()> = Mutex::new(());

struct UmaskGuard(Mode);
impl UmaskGuard {
    fn set(mode: Mode) -> Self { Self(umask(mode)) }
}
impl Drop for UmaskGuard {
    fn drop(&mut self) { let _ = umask(self.0); }
}

fn child_umask(path: &str) -> Option<Mode> {
    // CIS umask 027: group-write plus every other-class bit.
    (path == paths::DNF).then_some(Mode::S_IWGRP | Mode::S_IRWXO)
}

fn spawn_with_umask(path: &str, command: &mut Command) -> io::Result<Child> {
    let _lock = SPAWN_UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = child_umask(path).map(UmaskGuard::set);
    command.spawn()
}

pub(crate) struct SystemRunner;
impl Runner for SystemRunner {
    fn output(&self, path: &str, args: &[&str]) -> io::Result<Vec<u8>> {
        let mut cmd = Command::new(path);
        cmd.args(args).env_clear()
            .env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = spawn_with_umask(path, &mut cmd)?;
        let mut output = Vec::new();
        let read = child.stdout.take().ok_or_else(|| io::Error::other("missing stdout"))?
            .take((LIMIT + 1) as u64).read_to_end(&mut output);
        if read.is_err() || output.len() > LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("child output exceeds limit or cannot be read"));
        }
        if !child.wait()?.success() { return Err(io::Error::other("child failed")); }
        Ok(output)
    }
    fn docs(&self) -> io::Result<Option<Vec<u8>>> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW)
            .open(paths::DOCS) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
        if !file.metadata()?.is_file() { return Err(io::Error::other("invalid docs configuration")); }
        let mut data = Vec::new();
        file.take(4097).read_to_end(&mut data)?;
        if data.len() > 4096 { return Err(io::Error::other("docs configuration too large")); }
        Ok(Some(data))
    }
}

/// Returns None for verbs which are not implemented by this module.
pub(crate) fn dispatch<R: Runner>(runner: &R, verb: &str, input: &[u8]) -> Option<Result<serde_json::Value, &'static str>> {
    if !matches!(verb, "repo-list" | "remote-list" | "docs-state") { return None; }
    if serde_json::from_slice::<Empty>(input).is_err() { return Some(Err("invalid-input")); }
    Some(match verb {
        "repo-list" => runner.output(paths::DNF, &["--assumeno", "--dump-repo-config=*"])
            .and_then(|bytes| String::from_utf8(bytes).map_err(|_| io::Error::other("invalid UTF-8")))
            .map(|output| serde_json::json!({"output": output})).map_err(|_| "command-failed"),
        "remote-list" => runner.output(paths::FLATPAK, &["remotes", "--system", "--columns=name,url,collection,filter,options"])
            .and_then(|bytes| String::from_utf8(bytes).map_err(|_| io::Error::other("invalid UTF-8")))
            .map(|output| serde_json::json!({"output": output})).map_err(|_| "command-failed"),
        "docs-state" => runner.docs().and_then(|data| match data {
            None => Ok(serde_json::json!({"enabled": false})),
            Some(bytes) if bytes == DOCS_TEMPLATE.as_bytes() => Ok(serde_json::json!({"enabled": true})),
            Some(_) => Err(io::Error::other("unrecognized docs configuration")),
        }).map_err(|_| "invalid-config"),
        _ => Err("invalid-input"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Fake { calls: RefCell<Vec<(String, Vec<String>)>>, docs: Option<Vec<u8>>, fail: bool }
    impl Runner for Fake {
        fn output(&self, path: &str, args: &[&str]) -> io::Result<Vec<u8>> {
            self.calls.borrow_mut().push((path.into(), args.iter().map(|s| (*s).into()).collect()));
            if self.fail { Err(io::Error::other("failure")) } else { Ok(b"test\n".to_vec()) }
        }
        fn docs(&self) -> io::Result<Option<Vec<u8>>> { Ok(self.docs.clone()) }
    }
    fn fake() -> Fake { Fake { calls: RefCell::new(Vec::new()), docs: None, fail: false } }
    #[test] fn lists_use_fixed_commands_and_reject_extra_fields() {
        let f = fake();
        assert!(dispatch(&f, "repo-list", br#"{"extra":1}"#).unwrap().is_err());
        assert!(f.calls.borrow().is_empty());
        assert!(dispatch(&f, "repo-list", b"{}").unwrap().is_ok());
        assert!(dispatch(&f, "remote-list", b"{}").unwrap().is_ok());
        assert_eq!(f.calls.borrow()[0].0, paths::DNF);
        assert_eq!(f.calls.borrow()[0].1, ["--assumeno", "--dump-repo-config=*"]);
        assert_eq!(f.calls.borrow()[1].0, paths::FLATPAK);
    }
    #[test] fn docs_state_only_recognizes_owned_template() {
        let mut f = fake();
        assert_eq!(dispatch(&f, "docs-state", b"{}").unwrap().unwrap()["enabled"], false);
        f.docs = Some(DOCS_TEMPLATE.as_bytes().to_vec());
        assert_eq!(dispatch(&f, "docs-state", b"{}").unwrap().unwrap()["enabled"], true);
        f.docs = Some(b"[main]\ntsflags=evil\n".to_vec());
        assert!(dispatch(&f, "docs-state", b"{}").unwrap().is_err());
    }
    #[test] fn child_failure_is_not_success() {
        let mut f = fake(); f.fail = true;
        assert!(dispatch(&f, "remote-list", b"{}").unwrap().is_err());
    }
    #[test] fn readonly_dnf5_spawn_uses_027_and_flatpak_keeps_helper_umask() {
        const MARKER: &str = "AVALON_TEST_READONLY_UMASK_CHILD";
        if std::env::var_os(MARKER).is_none() {
            // Same process as autoupdate::core quiescence tests: an extra child
            // makes those tests fail closed. Hold their gate until this probe exits.
            let _gate = crate::autoupdate::core::lock_subprocess_gate();
            let exe = std::env::current_exe().unwrap();
            let status = Command::new(&exe)
                .arg("readonly_dnf5_spawn_uses_027_and_flatpak_keeps_helper_umask")
                .env(MARKER, "1")
                .status()
                .unwrap();
            assert!(status.success(), "child readonly umask test failed");
            return;
        }
        let private = Mode::S_IRWXG | Mode::S_IRWXO; // 0o077
        let _ = umask(private);
        assert_eq!(child_umask(paths::DNF), Some(Mode::S_IWGRP | Mode::S_IRWXO));
        assert_eq!(child_umask(paths::FLATPAK), None);
        let read_current_umask = || {
            let current = umask(private);
            let _ = umask(current);
            current
        };
        let mut dnf_probe = Command::new("/bin/sh");
        dnf_probe.args(["-c", "umask"]).stdout(Stdio::piped()).stderr(Stdio::null());
        let dnf_out = spawn_with_umask(paths::DNF, &mut dnf_probe).unwrap().wait_with_output().unwrap();
        assert!(dnf_out.status.success());
        assert_eq!(String::from_utf8_lossy(&dnf_out.stdout).trim(), "0027");
        assert_eq!(read_current_umask(), private);

        let mut flatpak_probe = Command::new("/bin/sh");
        flatpak_probe.args(["-c", "umask"]).stdout(Stdio::piped()).stderr(Stdio::null());
        let flatpak_out = spawn_with_umask(paths::FLATPAK, &mut flatpak_probe).unwrap().wait_with_output().unwrap();
        assert!(flatpak_out.status.success());
        assert_eq!(String::from_utf8_lossy(&flatpak_out.stdout).trim(), "0077");
        assert_eq!(read_current_umask(), private);

        let mut bad = Command::new("/nonexistent-avalonos-umask-test");
        assert!(spawn_with_umask(paths::DNF, &mut bad).is_err());
        assert_eq!(read_current_umask(), private);
    }
}
