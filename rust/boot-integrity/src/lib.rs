//! Bounded parsing and comparison of AvalonOS boot baseline records.
//!
//! This library is not a complete boot integrity service. In particular, callers
//! must establish a trusted inventory and serialize state changes under the lock.
pub mod marker;
pub mod rpm;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use sha2::{Digest, Sha256};

const MAX_RECORD: usize = 4 * 1024 * 1024;
const MAX_FILES: usize = 8192;
const MAX_PATH: usize = 4096;
const HEADER: &str = "# avalonos boot baseline v1";
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub digest: String,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub default: String,
    pub files: BTreeMap<String, Entry>,
}

fn invalid(message: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }

/// Require an absolute, normalized boot path with no control or whitespace characters.
pub fn valid_boot_path(path: &str) -> bool {
    if path.len() > MAX_PATH || path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let p = Path::new(path);
    p.starts_with("/boot") && p != Path::new("/boot") &&
        p.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_))) &&
        !path.contains("//") && !path.ends_with('/') && !path.split('/').any(|s| s == "." || s == "..")
}

impl Record {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_RECORD { return Err(invalid("record too large")); }
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("record is not UTF-8"))?;
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) { return Err(invalid("invalid record header")); }
        let default = lines.next().and_then(|l| l.strip_prefix("default="))
            .filter(|p| valid_boot_path(p)).ok_or_else(|| invalid("invalid default"))?.to_owned();
        let mut files = BTreeMap::new();
        for line in lines {
            if files.len() >= MAX_FILES { return Err(invalid("too many entries")); }
            let mut fields = line.split(' ');
            let digest = fields.next().ok_or_else(|| invalid("missing digest"))?;
            let size = fields.next().ok_or_else(|| invalid("missing size"))?;
            let class = fields.next().ok_or_else(|| invalid("missing class"))?;
            let path = fields.next().ok_or_else(|| invalid("missing path"))?;
            if fields.next().is_some() || digest.len() != 64 ||
                !digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) ||
                class != "FAIL" || !valid_boot_path(path) || size.is_empty() ||
                !size.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid("invalid entry"));
            }
            let size = size.parse::<u64>().map_err(|_| invalid("invalid size"))?;
            if files.insert(path.to_owned(), Entry { digest: digest.to_owned(), size }).is_some() {
                return Err(invalid("duplicate path"));
            }
        }
        if !files.contains_key(&default) { return Err(invalid("default missing from record")); }
        Ok(Self { default, files })
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = format!("{HEADER}\ndefault={}\n", self.default);
        for (path, entry) in &self.files {
            out.push_str(&format!("{} {} FAIL {}\n", entry.digest, entry.size, path));
            if out.len() > MAX_RECORD { return Err(invalid("record too large")); }
        }
        let parsed = Self::parse(out.as_bytes())?;
        if parsed != *self { return Err(invalid("invalid record")); }
        Ok(out.into_bytes())
    }

    /// Return every added, removed, or changed path in deterministic order.
    pub fn changed_paths(&self, current: &Self) -> Vec<String> {
        let mut paths = self.files.keys().chain(current.files.keys()).cloned().collect::<Vec<_>>();
        paths.sort();
        paths.dedup();
        paths.retain(|p| self.files.get(p) != current.files.get(p));
        paths
    }
}

/// Hash one already-selected regular file, rejecting a symlink at the leaf.
/// The caller must also ensure every parent directory is trusted and not a symlink.
pub fn hash_file(path: &Path) -> io::Result<Entry> {
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    if !file.metadata()?.is_file() { return Err(invalid("not a regular file")); }
    let mut hash = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 { break; }
        size = size.checked_add(count as u64).ok_or_else(|| invalid("file too large"))?;
        hash.update(&buffer[..count]);
    }
    Ok(Entry { digest: hex::encode(&hash.finalize()[..]), size })
}

fn checked_dir(root: &Path, relative: &Path, uid: u32, target_mode: u32, repair_from: u32, err_msg: &str) -> io::Result<File> {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::Mode;
    use nix::sys::stat::mkdirat;
    let mut dir = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(root)?;
    let components: Vec<_> = relative.components().collect();
    if components.is_empty() { return Err(invalid("invalid state directory")); }
    let mut created = false;
    for (index, component) in components.iter().enumerate() {
        let m = dir.metadata()?;
        if !m.is_dir() || m.uid() != uid || m.mode() & 0o022 != 0 { return Err(invalid("insecure state ancestor")); }
        let Component::Normal(name) = component else { return Err(invalid("invalid state directory")); };
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let fd = match openat(&dir, *name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::ENOENT) if index + 1 == components.len() => {
                match mkdirat(&dir, *name, Mode::from_bits_truncate(target_mode)) {
                    Ok(()) => created = true,
                    Err(nix::errno::Errno::EEXIST) => (),
                    Err(e) => return Err(e.into()),
                }
                openat(&dir, *name, flags, Mode::empty()).map_err(io::Error::from)?
            }
            Err(e) => return Err(e.into()),
        };
        dir = File::from(fd);
    }
    let m = dir.metadata()?;
    if !m.is_dir() || m.uid() != uid || m.gid() != if uid == 0 { 0 } else { nix::unistd::getgid().as_raw() } { return Err(invalid(err_msg)); }
    if created && (m.mode() & 0o7777) != target_mode {
        dir.set_permissions(fs::Permissions::from_mode(target_mode))?;
    } else {
        match m.mode() & 0o7777 {
            mode if mode == target_mode => (),
            mode if mode == repair_from => dir.set_permissions(fs::Permissions::from_mode(target_mode))?,
            _ => return Err(invalid(err_msg)),
        }
    }
    Ok(dir)
}

/// Open each component without following links and retain the validated 0700 state directory.
pub fn private_dir(root: &Path, relative: &Path, uid: u32) -> io::Result<File> {
    // 0.3.2 installed /var/lib/avalonos as 0755; retain the upgrade repair.
    checked_dir(root, relative, uid, 0o700, 0o755, "insecure state directory")
}

/// Open each component without following links and retain the validated 0755 runtime directory.
/// /run/avalonos is shared with user-readable files (/run/avalonos/niri-gpu.kdl, gpu.env);
/// root-only files inside it are written 0600 individually.
pub fn runtime_dir(root: &Path, relative: &Path, uid: u32) -> io::Result<File> {
    // 0.4.6 previously tightened /run/avalonos to 0700; repair back to 0755.
    checked_dir(root, relative, uid, 0o755, 0o700, "insecure runtime directory")
}

/// Replace a state file relative to the validated directory descriptor.
pub fn atomic_write_at(dir: &File, name: &str, contents: &[u8]) -> io::Result<()> {
    use nix::fcntl::{openat, renameat, OFlag};
    use nix::sys::stat::Mode;
    use nix::unistd::{unlinkat, UnlinkatFlags};
    if name.is_empty() || name.len() > 128 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)) || name == "." || name == ".." { return Err(invalid("invalid state filename")); }
    if contents.len() > MAX_RECORD { return Err(invalid("state too large")); }
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = format!(".{name}.{}.{sequence}.tmp", std::process::id());
    let fd = openat(dir, temp.as_str(), OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::from_bits_truncate(0o600)).map_err(io::Error::from)?;
    let result = (|| {
        let mut file = File::from(fd);
        file.write_all(contents)?; file.sync_all()?;
        renameat(dir, temp.as_str(), dir, name).map_err(io::Error::from)?;
        dir.sync_all()
    })();
    if result.is_err() { let _ = unlinkat(dir, temp.as_str(), UnlinkatFlags::NoRemoveDir); }
    result
}

/// Open a state file relative to a validated directory.
pub fn open_at(dir: &File, name: &str, flags: nix::fcntl::OFlag, mode: nix::sys::stat::Mode) -> io::Result<File> {
    use nix::fcntl::{openat, OFlag};
    openat(dir, name, flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, mode).map(File::from).map_err(io::Error::from)
}

/// Test for an entry without following a symlink.
pub fn exists_at(dir: &File, name: &str) -> io::Result<bool> {
    use nix::fcntl::AtFlags;
    match nix::sys::stat::fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true), Err(nix::errno::Errno::ENOENT) => Ok(false), Err(e) => Err(e.into()),
    }
}

pub fn remove_at(dir: &File, name: &str) -> io::Result<()> {
    use nix::unistd::{unlinkat, UnlinkatFlags};
    match unlinkat(dir, name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(nix::errno::Errno::ENOENT) => Ok(()), Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    fn entry() -> Entry { Entry { digest: "a".repeat(64), size: 4 } }
    fn record() -> Record { Record { default: "/boot/vmlinuz-1".into(), files: [("/boot/vmlinuz-1".into(), entry())].into_iter().collect() } }
    #[test] fn record_round_trip_and_diff() {
        let old = record();
        assert_eq!(Record::parse(&old.encode().expect("encode")).expect("parse"), old);
        let mut new = old.clone();
        new.files.insert("/boot/initramfs-1.img".into(), entry());
        assert_eq!(old.changed_paths(&new), vec!["/boot/initramfs-1.img"]);
    }
    #[test] fn rejects_bad_records() {
        let good = String::from_utf8(record().encode().expect("encode")).expect("utf8");
        for bad in [good.replace(" FAIL ", " WARN "), good.replace("/boot/vmlinuz-1", "/boot/../etc/passwd"), format!("{good}{}", good.lines().last().expect("entry"))] {
            assert!(Record::parse(bad.as_bytes()).is_err());
        }
    }
    #[test] fn hashes_and_rejects_symlink() {
        let d = tempfile::tempdir().expect("tempdir");
        let p = d.path().join("file"); fs::write(&p, b"abc").expect("write");
        assert_eq!(hash_file(&p).expect("hash").digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let link = d.path().join("link"); symlink(&p, &link).expect("symlink");
        assert!(hash_file(&link).is_err());
    }
    #[test] fn writable_ancestor_is_refused() {
        let d = tempfile::tempdir().expect("tempdir");
        let parent = d.path().join("var");
        fs::create_dir(&parent).expect("parent");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o775)).expect("mode");
        assert!(private_dir(d.path(), Path::new("var/state"), nix::unistd::getuid().as_raw()).is_err());
    }
    #[test] fn state_entry_operations_do_not_follow_symlinks() {
        let d = tempfile::tempdir().expect("tempdir");
        let dir = File::open(d.path()).expect("dir");
        fs::write(d.path().join("target"), b"data").expect("target");
        symlink("target", d.path().join("link")).expect("link");
        assert!(exists_at(&dir, "link").expect("exists"));
        assert!(open_at(&dir, "link", nix::fcntl::OFlag::O_RDONLY, nix::sys::stat::Mode::empty()).is_err());
        remove_at(&dir, "link").expect("remove");
        assert!(!exists_at(&dir, "link").expect("absent"));
        assert_eq!(fs::read(d.path().join("target")).expect("target"), b"data");
    }
    #[test] fn replaced_directory_does_not_redirect_write() {
        let d = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::getuid().as_raw();
        let dir = private_dir(d.path(), Path::new("state"), uid).expect("state");
        fs::create_dir(d.path().join("attacker")).expect("attacker");
        fs::rename(d.path().join("state"), d.path().join("original")).expect("move");
        symlink(d.path().join("attacker"), d.path().join("state")).expect("link");
        atomic_write_at(&dir, "baseline", b"safe").expect("write");
        assert_eq!(fs::read(d.path().join("original/baseline")).expect("read"), b"safe");
        assert!(!d.path().join("attacker/baseline").exists());
    }
    #[test] fn atomic_replace_is_private() {
        let d = tempfile::tempdir().expect("tempdir");
        let dir = File::open(d.path()).expect("dir");
        atomic_write_at(&dir, "baseline", b"old").expect("first");
        atomic_write_at(&dir, "baseline", b"new").expect("second");
        let p = d.path().join("baseline");
        assert_eq!(fs::read(&p).expect("read"), b"new");
        assert_eq!(fs::metadata(p).expect("metadata").permissions().mode() & 0o777, 0o600);
        assert!(atomic_write_at(&dir, "../escape", b"x").is_err());
    }
    #[test] fn runtime_dir_keeps_and_repairs_0755_and_refuses_writable() {
        let d = tempfile::tempdir().expect("tempdir");
        let uid = nix::unistd::getuid().as_raw();
        let path = d.path().join("run");
        runtime_dir(d.path(), Path::new("run"), uid).expect("create");
        assert_eq!(fs::metadata(&path).expect("metadata").mode() & 0o7777, 0o755);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("tighten");
        runtime_dir(d.path(), Path::new("run"), uid).expect("repair");
        assert_eq!(fs::metadata(&path).expect("metadata").mode() & 0o7777, 0o755);
        for mode in [0o775, 0o777, 0o720, 0o702] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("writable mode");
            assert_eq!(runtime_dir(d.path(), Path::new("run"), uid).unwrap_err().to_string(), "insecure runtime directory");
            assert_eq!(fs::metadata(&path).expect("metadata").mode() & 0o7777, mode);
        }
    }
}

/// Terminate a subprocess and its isolated process group, then reap its leader.
pub fn kill_process_group(child: &mut std::process::Child) {
    use nix::sys::signal::{killpg, Signal};
    use nix::unistd::Pid;
    let signalled = i32::try_from(child.id()).ok().is_some_and(|pid| killpg(Pid::from_raw(pid), Signal::SIGKILL).is_ok());
    if !signalled { let _ = child.kill(); }
    let _ = child.wait();
}
