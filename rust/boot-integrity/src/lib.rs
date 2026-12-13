//! Bounded parsing and comparison of AvalonOS boot baseline records.
//!
//! This library is not a complete boot integrity service. In particular, callers
//! must establish a trusted inventory and serialize state changes under the lock.
pub mod marker;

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

/// Open each component without following links and retain the validated directory.
pub fn private_dir(root: &Path, relative: &Path, uid: u32) -> io::Result<File> {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::Mode;
    use nix::unistd::mkdirat;
    let mut dir = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(root)?;
    let components: Vec<_> = relative.components().collect();
    if components.is_empty() { return Err(invalid("invalid state directory")); }
    for (index, component) in components.iter().enumerate() {
        let m = dir.metadata()?;
        if !m.is_dir() || m.uid() != uid || m.mode() & 0o022 != 0 { return Err(invalid("insecure state ancestor")); }
        let Component::Normal(name) = component else { return Err(invalid("invalid state directory")); };
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let fd = match openat(&dir, *name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::ENOENT) if index + 1 == components.len() => {
                match mkdirat(&dir, *name, Mode::from_bits_truncate(0o700)) {
                    Ok(()) | Err(nix::errno::Errno::EEXIST) => (),
                    Err(e) => return Err(e.into()),
                }
                openat(&dir, *name, flags, Mode::empty()).map_err(io::Error::from)?
            }
            Err(e) => return Err(e.into()),
        };
        dir = File::from(fd);
    }
    let m = dir.metadata()?;
    if !m.is_dir() || m.uid() != uid || (uid == 0 && m.gid() != 0) { return Err(invalid("insecure state directory")); }
    if m.mode() & 0o7077 != 0 { dir.set_permissions(fs::Permissions::from_mode(0o700))?; }
    Ok(dir)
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

/// Replace a file inside an already trusted, private directory, and sync both
/// the data and directory. A caller must hold the shared state lock.
pub fn atomic_write(dir: &Path, name: &str, contents: &[u8]) -> io::Result<()> {
    if name.is_empty() || name.len() > 128 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)) || name == "." || name == ".." {
        return Err(invalid("invalid state filename"));
    }
    if contents.len() > MAX_RECORD { return Err(invalid("state too large")); }
    let directory = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(dir)?;
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = dir.join(format!(".{}.{}.{}.tmp", name, std::process::id(), sequence));
    let mut created = false;
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&temp)?;
        created = true;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temp, dir.join(name))?;
        directory.sync_all()
    })();
    if result.is_err() && created { let _ = fs::remove_file(&temp); }
    result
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
    #[test] fn atomic_replace_is_private() {
        let d = tempfile::tempdir().expect("tempdir");
        atomic_write(d.path(), "baseline", b"old").expect("first");
        atomic_write(d.path(), "baseline", b"new").expect("second");
        let p = d.path().join("baseline");
        assert_eq!(fs::read(&p).expect("read"), b"new");
        assert_eq!(fs::metadata(p).expect("metadata").permissions().mode() & 0o777, 0o600);
        assert!(atomic_write(d.path(), "../escape", b"x").is_err());
    }
}
