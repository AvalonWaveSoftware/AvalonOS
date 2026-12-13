//! Descriptor-relative repair of libdnf5's top-level state files.
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use nix::fcntl::{openat, AtFlags, OFlag};
use nix::sys::stat::{fchmod, fstatat, Mode};
use nix::unistd::{fchown, Gid, Uid};

fn open_dir(parent: &File, name: &str) -> io::Result<File> {
    let before = fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
    let fd = openat(parent, name, OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::empty())?;
    let file = File::from(fd);
    let after = file.metadata()?;
    if !after.is_dir() || before.st_dev != after.dev() || before.st_ino != after.ino() {
        return Err(io::Error::other("libdnf5 directory changed during traversal"));
    }
    Ok(file)
}

fn repair_fd(file: &File, mode: u32) -> io::Result<()> {
    fchown(file, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)))?;
    fchmod(file, Mode::from_bits_truncate(mode))?;
    Ok(())
}

/// Repair only the fixed system path. Errors are surfaced to the scriptlet.
pub fn repair() -> io::Result<()> {
    let mut dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(Path::new("/"))?;
    for component in ["usr", "lib", "sysimage", "libdnf5"] {
        let parent = dir.metadata()?;
        if parent.uid() != 0 || parent.mode() & 0o022 != 0 {
            return Err(io::Error::other("unsafe libdnf5 parent directory"));
        }
        match open_dir(&dir, component) {
            Ok(next) => dir = next,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    repair_fd(&dir, 0o755)?;
    // procfs opens the already-held directory descriptor, not the pathname
    // used to find it. Every candidate is subsequently opened relative to it.
    let entries = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() { continue; }
        let before = fs::symlink_metadata(entry.path())?;
        if !before.is_file() { return Err(io::Error::other("libdnf5 file changed during enumeration")); }
        if before.nlink() != 1 { return Err(io::Error::other("unsafe libdnf5 file link count")); }
        let fd = openat(&dir, entry.file_name().as_os_str(), OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK, Mode::empty())?;
        let file = File::from(fd);
        let after = file.metadata()?;
        if !after.is_file() || after.nlink() != 1 || before.dev() != after.dev() || before.ino() != after.ino() || before.uid() != after.uid() {
            return Err(io::Error::other("libdnf5 file changed during repair"));
        }
        repair_fd(&file, 0o644)?;
    }
    Ok(())
}
