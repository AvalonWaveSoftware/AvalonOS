//! Privileged operations for the first-boot transaction.
//!
//! Passwords are sent to children only over stdin. Test path overrides are
//! honored only when the explicit test hook is enabled.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nix::fcntl::{AT_FDCWD, AtFlags};
use nix::unistd::{Gid, Uid, User, fchownat};

/// Retain an already configured root password when GRUB setup fails.
pub const RELOCK_ROOT_ON_GRUB_FAILURE: bool = false;

/// Restrict all fixture overrides to explicitly requested test runs.
pub fn hooks() -> bool {
    env::var("AVALONOS_TEST_HOOKS").as_deref() == Ok("1")
}

fn path_override(key: &str, default: &str) -> PathBuf {
    if hooks() {
        if let Some(path) = env::var_os(key) {
            return path.into();
        }
    }
    default.into()
}

/// Completion marker; its presence alone means setup finished.
pub fn flag() -> PathBuf {
    path_override("AVALONOS_USER_READY", "/var/lib/avalonos/user-ready")
}

/// Unified Fedora GRUB configuration path (never the vfat EFI copy).
pub fn grub_path() -> PathBuf {
    path_override("AVALONOS_GRUB_USER_CFG", "/boot/grub2/user.cfg")
}

fn grub_config() -> PathBuf {
    path_override("AVALONOS_GRUB_CONFIG", "/boot/grub2/grub.cfg")
}

fn command(name: &str) -> Command {
    if hooks() {
        if let Some(dir) = env::var_os("AVALONOS_TEST_PATH") {
            return Command::new(Path::new(&dir).join(name));
        }
    }
    let mut cmd = Command::new(name);
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd
}

fn run(name: &str, args: &[&str]) -> io::Result<bool> {
    Ok(command(name)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success())
}

/// Write a bounded secret input to a child and overwrite the buffer afterward.
fn with_input(name: &str, args: &[&str], input: &mut Vec<u8>) -> io::Result<bool> {
    let result = (|| {
        let mut child = command(name)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let write = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("stdin unavailable"))?
            .write_all(input);
        let status = child.wait()?;
        write?;
        Ok(status.success())
    })();
    input.fill(0);
    result
}

fn status(name: &str) -> Option<String> {
    let output = command("passwd")
        .args(["-S", "--", name])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()?
        .split_whitespace()
        .nth(1)
        .map(str::to_owned)
}

/// A usable account has a password, not NP or a locked password.
pub fn usable(name: &str) -> bool {
    matches!(status(name).as_deref(), Some("P" | "PS"))
}

fn locked_root() -> bool {
    matches!(status("root").as_deref(), Some("L"))
}

/// Verify the requested final root state before writing the completion marker.
pub fn root_matches(should_be_locked: bool) -> bool {
    if should_be_locked {
        locked_root()
    } else {
        usable("root")
    }
}

/// Lock root and verify status independently, even if the command fails.
pub fn lock_root() -> bool {
    let command_succeeded = run("passwd", &["-l", "root"]).unwrap_or(false);
    let verified_locked = locked_root();
    command_succeeded && verified_locked
}

/// Reject unknown status and immediately lock an existing NP root account.
pub fn ensure_root_safe() -> bool {
    match status("root").as_deref() {
        Some("L" | "LK" | "P" | "PS") => true,
        // Unknown status must not be treated as safe. Attempt a lock and
        // independently verify it, including when status lookup itself failed.
        _ => lock_root(),
    }
}

/// Re-lock root when a root transaction returns early or unwinds.
struct RootRollback {
    armed: bool,
}

impl Drop for RootRollback {
    fn drop(&mut self) {
        if self.armed {
            let _ = lock_root();
        }
    }
}

/// Set root with YESCRYPT or keep it locked; recover and verify on failure.
pub fn set_root(password: &[u8]) -> bool {
    if password.is_empty() {
        if lock_root() {
            return true;
        }
        let _ = lock_root();
        return false;
    }
    let mut rollback = RootRollback { armed: true };
    // Lock first, so interruption before the replacement is committed cannot
    // leave an unlocked empty root password. chpasswd installs the new hash.
    if !lock_root() {
        return false;
    }
    let mut input = Vec::with_capacity(6 + password.len());
    input.extend_from_slice(b"root:");
    input.extend_from_slice(password);
    input.push(b'\n');
    let changed = with_input("chpasswd", &["-c", "YESCRYPT"], &mut input).unwrap_or(false);
    if hooks() && env::var("AVALONOS_TEST_PANIC_STAGE").as_deref() == Ok("root") {
        panic!("injected root failure");
    }
    if changed && usable("root") {
        rollback.armed = false;
        return true;
    }
    false
}

/// Resume only when UID 1000 has a usable password.
pub fn daily_ready() -> bool {
    if hooks() && env::var("AVALONOS_TEST_DAILY_READY").as_deref() == Ok("1") {
        return true;
    }
    User::from_uid(Uid::from_raw(1000))
        .ok()
        .flatten()
        .is_some_and(|user| usable(&user.name))
}

/// Treat account lookup failures as unavailable, rather than accepting a name.
pub fn name_available(name: &str) -> bool {
    if hooks() && env::var("AVALONOS_TEST_TAKEN").as_deref() == Ok(name) {
        return false;
    }
    matches!(User::from_name(name), Ok(None))
}

fn owner(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    fchownat(
        AT_FDCWD,
        path,
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    )
    .map_err(io::Error::other)
}

fn real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_dir())
}

/// Copy the vault without following source or destination symlinks.
fn copy_tree(src: &Path, dest: &Path, uid: u32, gid: u32) -> io::Result<()> {
    fs::create_dir(dest)?;
    owner(dest, uid, gid)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let source = entry.path();
        let target = dest.join(entry.file_name());
        let metadata = fs::symlink_metadata(&source)?;
        if metadata.file_type().is_symlink() {
            symlink(fs::read_link(source)?, &target)?;
            owner(&target, uid, gid)?;
        } else if metadata.is_dir() {
            copy_tree(&source, &target, uid, gid)?;
        } else if metadata.is_file() {
            fs::copy(&source, &target)?;
            owner(&target, uid, gid)?;
        } else {
            return Err(io::Error::other("unsupported vault entry"));
        }
    }
    fs::set_permissions(dest, fs::Permissions::from_mode(fs::metadata(src)?.mode() & 0o7777))?;
    Ok(())
}

/// Install the vault, initialize kanshi, and harden top-level init files.
fn home_setup(home: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let src = path_override("AVALONOS_DOCS_SRC", "/usr/share/avalonos/docs");
    let dest = home.join("AvalonOS-Docs");
    if real_dir(&src) && fs::symlink_metadata(&dest).is_err() {
        copy_tree(&src, &dest, uid, gid)?;
        let _ = command("restorecon")
            .arg("-RF")
            .arg(&dest)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    if !real_dir(home) {
        return Ok(());
    }
    let config = home.join(".config");
    if fs::symlink_metadata(&config).is_err() {
        fs::create_dir(&config)?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o700))?;
        owner(&config, uid, gid)?;
    }
    if real_dir(&config) {
        let kanshi = config.join("kanshi");
        if fs::symlink_metadata(&kanshi).is_err() {
            fs::create_dir(&kanshi)?;
        }
        if real_dir(&kanshi) {
            fs::set_permissions(&kanshi, fs::Permissions::from_mode(0o700))?;
            owner(&kanshi, uid, gid)?;
        }
    }
    if let Ok(entries) = fs::read_dir(home) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with('.')
                || name.len() < 2
                || !name[1..].chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-' || c == ' ')
            {
                continue;
            }
            let path = entry.path();
            if let Ok(metadata) = fs::symlink_metadata(&path) {
                if metadata.is_dir() {
                    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
                } else if metadata.is_file() {
                    fs::set_permissions(path, fs::Permissions::from_mode(metadata.mode() & 0o740))?;
                }
            }
        }
    }
    Ok(())
}

/// Remove only an account that this invocation may have created.
struct UserRollback<'a> {
    name: &'a str,
    armed: bool,
}

impl Drop for UserRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = run("userdel", &["-r", "--", self.name]);
        }
    }
}

/// Create the account, rolling back on any failure except a name-taken race.
pub fn create_user(name: &str, password: &[u8]) -> bool {
    let status = command("useradd")
        .args(["-m", "-s", "/bin/bash", "-G", "wheel,video,input,render", "--", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if status.as_ref().ok().and_then(|status| status.code()) == Some(9) {
        return false;
    }
    let mut rollback = UserRollback { name, armed: true };
    let success = (|| -> io::Result<bool> {
        if !status?.success() {
            return Ok(false);
        }
        if hooks() && env::var("AVALONOS_TEST_PANIC_STAGE").as_deref() == Ok("user") {
            panic!("injected user failure");
        }
        let mut input = Vec::with_capacity(name.len() + password.len() + 2);
        input.extend_from_slice(name.as_bytes());
        input.push(b':');
        input.extend_from_slice(password);
        input.push(b'\n');
        if !with_input("chpasswd", &[], &mut input)? {
            return Ok(false);
        }
        let linger = path_override("AVALONOS_LINGER_DIR", "/var/lib/systemd/linger");
        fs::create_dir_all(&linger)?;
        OpenOptions::new().create(true).append(true).open(linger.join(name))?;
        let (home, uid, gid) = if hooks() && env::var_os("AVALONOS_TEST_HOME").is_some() {
            (
                PathBuf::from(env::var_os("AVALONOS_TEST_HOME").unwrap()),
                Uid::current().as_raw(),
                Gid::current().as_raw(),
            )
        } else {
            let user = User::from_name(name)
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("user missing"))?;
            (user.dir, user.uid.as_raw(), user.gid.as_raw())
        };
        home_setup(&home, uid, gid)?;
        if !run("chage", &["-m", "1", "--", name])? {
            return Ok(false);
        }
        let xdg_available = if hooks() {
            env::var_os("AVALONOS_TEST_PATH")
                .is_some_and(|path| PathBuf::from(path).join("xdg-user-dirs-update").is_file())
        } else {
            ["/usr/bin/xdg-user-dirs-update", "/usr/sbin/xdg-user-dirs-update"]
                .iter()
                .any(|path| Path::new(path).is_file())
        };
        if xdg_available {
            let _ = run("su", &["-s", "/bin/bash", "-c", "xdg-user-dirs-update", name]);
        }
        Ok(usable(name))
    })()
    .unwrap_or(false);
    rollback.armed = !success;
    success
}

/// Find the most specific mount and determine whether Unix mode is meaningful.
fn mode_enforced_for_mounts(path: &Path, mounts: &str) -> bool {
    let mut best = 0;
    let mut filesystem = "";
    for line in mounts.lines() {
        let parts: Vec<_> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let mount = parts[1]
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        if path.starts_with(&mount) && mount.len() >= best {
            best = mount.len();
            filesystem = parts[2];
        }
    }
    !matches!(filesystem, "vfat" | "msdos" | "exfat" | "fuseblk")
}

fn mode_enforced(path: &Path) -> bool {
    let absolute = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    // Test fixtures can model filesystems without mounting on the host.
    let mounts_path = path_override("AVALONOS_TEST_MOUNTS", "/proc/mounts");
    let Ok(mounts) = fs::read_to_string(mounts_path) else {
        return true;
    };
    mode_enforced_for_mounts(&absolute, &mounts)
}

fn valid_hash(hash: &str) -> bool {
    let parts: Vec<_> = hash.split('.').collect();
    parts.len() == 6
        && parts[0] == "grub"
        && parts[1] == "pbkdf2"
        && parts[2] == "sha512"
        && !parts[3].is_empty()
        && parts[3].bytes().all(|c| c.is_ascii_digit())
        && parts[4..]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// Remove an incomplete unified GRUB configuration.
pub fn clear_grub() {
    let _ = fs::remove_file(grub_path());
}

fn grub_ready() -> bool {
    let path = grub_path();
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return false;
    };
    if !metadata.is_file() || (mode_enforced(&path) && metadata.mode() & 0o7777 != 0o600) {
        return false;
    }
    fs::read_to_string(path).ok().is_some_and(|content| {
        content
            .strip_prefix("GRUB2_PASSWORD=")
            .and_then(|value| value.strip_suffix('\n'))
            .is_some_and(valid_hash)
    })
}

/// Clear GRUB on early return or unwind; root relocking follows the policy flag.
struct GrubRollback {
    armed: bool,
}

impl Drop for GrubRollback {
    fn drop(&mut self) {
        if self.armed {
            clear_grub();
            if RELOCK_ROOT_ON_GRUB_FAILURE {
                let _ = lock_root();
            }
        }
    }
}

/// Generate a GRUB hash in a new session, atomically install it and verify it.
pub fn set_grub(password: &[u8]) -> bool {
    let mut rollback = GrubRollback { armed: true };
    let result = (|| -> io::Result<()> {
        let grub_command = if hooks() {
            env::var_os("AVALONOS_TEST_PATH")
                .map(|path| PathBuf::from(path).join("grub2-mkpasswd-pbkdf2"))
                .unwrap_or_else(|| "grub2-mkpasswd-pbkdf2".into())
        } else {
            "grub2-mkpasswd-pbkdf2".into()
        };
        let mut child = Command::new("/usr/bin/setsid")
            .arg(grub_command)
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut input = Vec::with_capacity(password.len() * 2 + 2);
        input.extend_from_slice(password);
        input.push(b'\n');
        input.extend_from_slice(password);
        input.push(b'\n');
        let written = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("stdin unavailable"))?
            .write_all(&input);
        input.fill(0);
        if let Err(error) = written {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(io::Error::other("hash failure"));
        }
        let output = String::from_utf8(output.stdout).map_err(io::Error::other)?;
        let hashes: Vec<_> = output.split_whitespace().filter(|value| valid_hash(value)).collect();
        if hashes.len() != 1 {
            return Err(io::Error::other("hash failure"));
        }
        let path = grub_path();
        let dir = path.parent().ok_or_else(|| io::Error::other("no parent"))?;
        fs::create_dir_all(dir)?;
        let mut temp = tempfile::Builder::new().prefix(".user.cfg-").tempfile_in(dir)?;
        temp.as_file().set_permissions(fs::Permissions::from_mode(0o600))?;
        writeln!(temp, "GRUB2_PASSWORD={}", hashes[0])?;
        temp.persist(&path).map_err(io::Error::other)?;
        if hooks() && env::var("AVALONOS_TEST_PANIC_STAGE").as_deref() == Ok("grub") {
            panic!("injected GRUB failure");
        }
        let mkconfig = command("grub2-mkconfig")
            .arg("-o")
            .arg(grub_config())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match mkconfig {
            Ok(status) if !status.success() => return Err(io::Error::other("mkconfig failed")),
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        if !grub_ready() {
            return Err(io::Error::other("configuration failed"));
        }
        Ok(())
    })();
    let success = result.is_ok();
    rollback.armed = !success;
    success
}

/// Exclusively create the marker after every setup step has succeeded.
pub fn mark_done() -> io::Result<()> {
    let path = flag();
    fs::create_dir_all(path.parent().ok_or_else(|| io::Error::other("no parent"))?)?;
    OpenOptions::new().write(true).create_new(true).open(path)?;
    Ok(())
}

/// Match the existing first-boot update and reboot sequence.
pub fn upgrade_and_reboot() {
    println!("\nfirst-boot setup complete.\nwaiting for network...");
    let _ = run("nm-online", &["-t", "90"]);
    println!("updating packages (this can take a few minutes)...\n");
    let _ = command("dnf")
        .args(["-y", "--setopt=install_weak_deps=False", "upgrade"])
        .status();
    println!("\nrebooting...");
    let _ = run("systemctl", &["reboot"]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_requires_complete_grub_format() {
        assert!(valid_hash("grub.pbkdf2.sha512.10000.ABCD.1234"));
        assert!(!valid_hash("grub.pbkdf2.sha512.10000.ABCD.1234.extra"));
        assert!(!valid_hash("grub.pbkdf2.sha512.not-a-number.ABCD.1234"));
    }

    #[test]
    fn copies_vault_symlinks_without_following_them() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("file"), "fixture").unwrap();
        symlink("file", src.join("link")).unwrap();
        copy_tree(&src, &dst, Uid::current().as_raw(), Gid::current().as_raw()).unwrap();
        assert!(fs::symlink_metadata(dst.join("link")).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(dst.join("file")).unwrap(), b"fixture");
    }

    #[test]
    fn mount_selection_handles_vfat_and_unix_filesystems() {
        let mounts = "dev / ext4 rw 0 0\ndev /boot vfat rw 0 0\ndev /boot/private xfs rw 0 0\n";
        assert!(!mode_enforced_for_mounts(Path::new("/boot/grub2/user.cfg"), mounts));
        assert!(mode_enforced_for_mounts(Path::new("/boot/private/user.cfg"), mounts));
        assert!(mode_enforced_for_mounts(Path::new("/bootleg/user.cfg"), mounts));
    }

    #[test]
    fn mount_selection_decodes_escaped_spaces() {
        let mounts = "dev / ext4 rw 0 0\ndev /media/My\\040Disk exfat rw 0 0\n";
        assert!(!mode_enforced_for_mounts(Path::new("/media/My Disk/user.cfg"), mounts));
    }

    #[test]
    fn real_dir_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let link = dir.path().join("link");
        fs::create_dir(&real).unwrap();
        symlink(&real, &link).unwrap();
        assert!(real_dir(&real));
        assert!(!real_dir(&link));
    }
}
