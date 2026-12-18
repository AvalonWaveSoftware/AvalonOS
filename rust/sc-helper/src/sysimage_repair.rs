//! Descriptor-relative repair of libdnf5's top-level state files.
//!
//! Every open is `openat`/`fstatat` with `O_NOFOLLOW` on a directory fd, and
//! mode/owner changes are `fchmod`/`fchown` on that fd. A name swapped for a
//! symlink between the check and the open is refused. CERT FIO45-C, POS35-C, ERR33-C.
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use nix::fcntl::{openat, AtFlags, OFlag};
use nix::sys::stat::{fchmod, fstatat, Mode};
use nix::unistd::{fchown, Gid, Uid};

const COMPONENTS: [&str; 4] = ["usr", "lib", "sysimage", "libdnf5"];

fn ancestor_ok(meta: &std::fs::Metadata) -> io::Result<()> {
    // Ownership is meaningful only for root. Non-root callers (unit tests)
    // still reject a group- or world-writable ancestor.
    let foreign_owner = nix::unistd::geteuid().is_root() && meta.uid() != 0;
    if !meta.is_dir() || foreign_owner || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other("unsafe libdnf5 parent directory"));
    }
    Ok(())
}

fn open_dir(parent: &File, name: &str) -> io::Result<File> {
    let before = fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
    if before.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(io::Error::other("libdnf5 path is not a directory"));
    }
    // Runs only under cfg(test); production builds ignore the label.
    race_point(&format!("fstatat-openat:{name}"));
    let fd = openat(
        parent,
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    let after = file.metadata()?;
    if !after.is_dir() || before.st_dev != after.dev() || before.st_ino != after.ino() {
        return Err(io::Error::other("libdnf5 directory changed during traversal"));
    }
    Ok(file)
}

fn repair_fd(file: &File, mode: u32) -> io::Result<()> {
    if nix::unistd::geteuid().is_root() {
        fchown(file, Some(Uid::from_raw(0)), Some(Gid::from_raw(0)))?;
    }
    fchmod(file, Mode::from_bits_truncate(mode))?;
    Ok(())
}

struct Candidate {
    name: OsString,
    dev: u64,
    ino: u64,
    uid: u32,
}

fn repair_files(dir: &File) -> io::Result<()> {
    // procfs opens the already-held directory descriptor, not a path that
    // could have been swapped. Candidates are then opened relative to it.
    let listed = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    let mut names = Vec::new();
    for entry in listed {
        let name = entry?.file_name();
        if name == "." || name == ".." {
            continue;
        }
        names.push(name);
    }
    let mut candidates = Vec::new();
    for name in names {
        let before = fstatat(dir, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW)?;
        let kind = before.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            // Refuse to follow. A symlink is not a state file.
            continue;
        }
        if kind != libc::S_IFREG {
            continue;
        }
        if before.st_nlink != 1 {
            return Err(io::Error::other("unsafe libdnf5 file link count"));
        }
        candidates.push(Candidate {
            name,
            dev: before.st_dev,
            ino: before.st_ino,
            uid: before.st_uid,
        });
    }
    for candidate in candidates {
        race_point(&format!("enumerate-open:{}", candidate.name.to_string_lossy()));
        let fd = openat(
            dir,
            candidate.name.as_os_str(),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
            Mode::empty(),
        )?;
        let file = File::from(fd);
        let after = file.metadata()?;
        if !after.is_file()
            || after.nlink() != 1
            || candidate.dev != after.dev()
            || candidate.ino != after.ino()
            || candidate.uid != after.uid()
        {
            return Err(io::Error::other("libdnf5 file changed during repair"));
        }
        repair_fd(&file, 0o644)?;
    }
    Ok(())
}

fn repair_tree(mut dir: File) -> io::Result<()> {
    for component in COMPONENTS {
        ancestor_ok(&dir.metadata()?)?;
        match open_dir(&dir, component) {
            Ok(next) => dir = next,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    repair_fd(&dir, 0o755)?;
    repair_files(&dir)
}

/// Repair `/usr/lib/sysimage/libdnf5` under the fixed `/` root.
/// No environment variable or argument can select another root.
pub fn repair() -> io::Result<()> {
    repair_at(Path::new("/"))
}

/// Repair `root/usr/lib/sysimage/libdnf5`. Production calls [`repair`].
pub fn repair_at(root: &Path) -> io::Result<()> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)?;
    repair_tree(dir)
}

fn race_point(label: &str) {
    #[cfg(test)]
    {
        RACE_HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(label);
            }
        });
    }
    #[cfg(not(test))]
    {
        let _ = label;
    }
}

#[cfg(test)]
thread_local! {
    static RACE_HOOK: std::cell::RefCell<Option<Box<dyn FnMut(&str)>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
fn set_race_hook(hook: Option<Box<dyn FnMut(&str)>>) {
    RACE_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct ResetHook;
    impl Drop for ResetHook {
        fn drop(&mut self) {
            set_race_hook(None);
        }
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn perm(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    fn write_file(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        set_mode(path, mode);
    }

    fn scaffold() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let state = root.join("usr/lib/sysimage/libdnf5");
        fs::create_dir_all(&state).unwrap();
        set_mode(root, 0o755);
        let mut cur = root.to_path_buf();
        for component in ["usr", "lib", "sysimage"] {
            cur.push(component);
            set_mode(&cur, 0o755);
        }
        set_mode(&state, 0o750);
        (tmp, state)
    }

    #[test]
    fn modes_fixed_to_0755_0644() {
        let (tmp, state) = scaffold();
        write_file(&state.join("packages.toml"), b"packages\n", 0o640);
        write_file(&state.join("system.toml"), b"system\n", 0o600);
        repair_at(tmp.path()).unwrap();
        assert_eq!(perm(&state), 0o755);
        assert_eq!(perm(&state.join("packages.toml")), 0o644);
        assert_eq!(perm(&state.join("system.toml")), 0o644);
        repair_at(tmp.path()).unwrap();
        assert_eq!(perm(&state), 0o755);
        assert_eq!(perm(&state.join("packages.toml")), 0o644);
        assert_eq!(perm(&state.join("system.toml")), 0o644);
    }

    #[test]
    fn watched_state_files_are_repaired_on_repeated_runs() {
        let (tmp, state) = scaffold();
        let path_unit = include_str!("../data/systemd/avalonos-libdnf5-state-repair.path");
        let files = ["packages.toml", "nevras.toml", "groups.toml", "environments.toml",
            "modules.toml", "system.toml", "transaction_history.sqlite",
            "transaction_history.sqlite-wal", "transaction_history.sqlite-shm"];
        for name in files {
            assert!(path_unit.lines().any(|line| line == format!("PathChanged=/usr/lib/sysimage/libdnf5/{name}")), "missing watch for {name}");
            write_file(&state.join(name), b"state", 0o640);
        }
        for _ in 0..2 {
            repair_at(tmp.path()).unwrap();
            assert_eq!(perm(&state), 0o755);
            for name in files {
                assert_eq!(perm(&state.join(name)), 0o644);
            }
        }
    }

    #[test]
    fn symlinked_libdnf5_dir_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let real = root.join("real");
        fs::create_dir_all(root.join("usr/lib/sysimage")).unwrap();
        fs::create_dir(&real).unwrap();
        write_file(&real.join("packages.toml"), b"x\n", 0o600);
        set_mode(&real, 0o700);
        set_mode(root, 0o755);
        let mut cur = root.to_path_buf();
        for component in ["usr", "lib", "sysimage"] {
            cur.push(component);
            set_mode(&cur, 0o755);
        }
        symlink(&real, root.join("usr/lib/sysimage/libdnf5")).unwrap();
        assert!(repair_at(root).is_err());
        assert!(fs::symlink_metadata(root.join("usr/lib/sysimage/libdnf5")).unwrap().file_type().is_symlink());
        assert_eq!(perm(&real), 0o700);
        assert_eq!(perm(&real.join("packages.toml")), 0o600);
    }

    #[test]
    fn symlinked_file_refused() {
        let (tmp, state) = scaffold();
        write_file(&state.join("packages.toml"), b"p\n", 0o640);
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        set_mode(&outside, 0o700);
        write_file(&outside.join("secret.txt"), b"secret\n", 0o600);
        let secret_uid = fs::symlink_metadata(outside.join("secret.txt")).unwrap().uid();
        symlink(outside.join("secret.txt"), state.join("link.toml")).unwrap();
        repair_at(tmp.path()).unwrap();
        assert_eq!(perm(&state), 0o755);
        assert_eq!(perm(&state.join("packages.toml")), 0o644);
        assert_eq!(perm(&outside), 0o700);
        assert_eq!(perm(&outside.join("secret.txt")), 0o600);
        assert_eq!(fs::symlink_metadata(outside.join("secret.txt")).unwrap().uid(), secret_uid);
        assert!(fs::symlink_metadata(state.join("link.toml")).unwrap().file_type().is_symlink());
    }

    #[test]
    fn hardlinked_file_refused() {
        let (tmp, state) = scaffold();
        write_file(&state.join("packages.toml"), b"p\n", 0o640);
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        set_mode(&outside, 0o700);
        write_file(&outside.join("secret.txt"), b"secret\n", 0o600);
        fs::hard_link(outside.join("secret.txt"), state.join("linked.toml")).unwrap();
        let secret_uid = fs::symlink_metadata(outside.join("secret.txt")).unwrap().uid();
        assert!(repair_at(tmp.path()).is_err());
        assert_eq!(perm(&outside.join("secret.txt")), 0o600);
        assert_eq!(perm(&outside), 0o700);
        assert_eq!(fs::symlink_metadata(outside.join("secret.txt")).unwrap().nlink(), 2);
        assert_eq!(fs::symlink_metadata(outside.join("secret.txt")).unwrap().uid(), secret_uid);
        // The hardlink was rejected before any file mode change.
        assert_eq!(perm(&state.join("packages.toml")), 0o640);
    }

    #[test]
    fn directory_swapped_for_symlink_between_fstatat_and_openat_refused() {
        let _reset = ResetHook;
        let (tmp, state) = scaffold();
        write_file(&state.join("packages.toml"), b"p\n", 0o640);
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        set_mode(&outside, 0o700);
        write_file(&outside.join("secret.txt"), b"s\n", 0o600);
        let sysimage = tmp.path().join("usr/lib/sysimage");
        let held = sysimage.join("libdnf5.held");
        let link_at = sysimage.join("libdnf5");
        let fired = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fired);
        let held_hook = held.clone();
        let link_hook = link_at.clone();
        let outside_hook = outside.clone();
        set_race_hook(Some(Box::new(move |label| {
            if label == "fstatat-openat:libdnf5" && !flag.swap(true, Ordering::SeqCst) {
                fs::rename(&link_hook, &held_hook).unwrap();
                symlink(&outside_hook, &link_hook).unwrap();
            }
        })));
        let result = repair_at(tmp.path());
        assert!(fired.load(Ordering::SeqCst), "directory swap hook did not run");
        assert!(result.is_err());
        assert!(fs::symlink_metadata(&link_at).unwrap().file_type().is_symlink());
        assert_eq!(perm(&held), 0o750);
        assert_eq!(perm(&held.join("packages.toml")), 0o640);
        assert_eq!(perm(&outside), 0o700);
        assert_eq!(perm(&outside.join("secret.txt")), 0o600);
    }

    #[test]
    fn file_swapped_between_enumeration_and_open_refused() {
        let _reset = ResetHook;
        let (tmp, state) = scaffold();
        let package = state.join("packages.toml");
        write_file(&package, b"p\n", 0o640);
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        set_mode(&outside, 0o700);
        let secret = outside.join("secret.txt");
        write_file(&secret, b"s\n", 0o600);
        let fired = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fired);
        let package_hook = package.clone();
        let secret_hook = secret.clone();
        let real = state.join("packages.toml.real");
        let real_hook = real.clone();
        set_race_hook(Some(Box::new(move |label| {
            if label == "enumerate-open:packages.toml" && !flag.swap(true, Ordering::SeqCst) {
                fs::rename(&package_hook, &real_hook).unwrap();
                symlink(&secret_hook, &package_hook).unwrap();
            }
        })));
        let result = repair_at(tmp.path());
        assert!(fired.load(Ordering::SeqCst), "file swap hook did not run");
        assert!(result.is_err());
        assert_eq!(perm(&real), 0o640);
        assert_eq!(perm(&secret), 0o600);
        assert_eq!(perm(&outside), 0o700);
        assert!(fs::symlink_metadata(&package).unwrap().file_type().is_symlink());
    }

    #[test]
    fn outside_targets_unchanged() {
        let (tmp, state) = scaffold();
        write_file(&state.join("packages.toml"), b"p\n", 0o640);
        write_file(&state.join("system.toml"), b"s\n", 0o640);
        let nested = state.join("subdir");
        fs::create_dir(&nested).unwrap();
        set_mode(&nested, 0o700);
        write_file(&nested.join("nested.toml"), b"n\n", 0o600);
        let other = tmp.path().join("usr/lib/sysimage/other");
        fs::create_dir(&other).unwrap();
        set_mode(&other, 0o700);
        write_file(&other.join("keep.txt"), b"k\n", 0o600);
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        set_mode(&outside, 0o711);
        write_file(&outside.join("secret.txt"), b"s\n", 0o600);
        symlink(outside.join("secret.txt"), state.join("link.toml")).unwrap();
        repair_at(tmp.path()).unwrap();
        assert_eq!(perm(&state), 0o755);
        assert_eq!(perm(&state.join("packages.toml")), 0o644);
        assert_eq!(perm(&state.join("system.toml")), 0o644);
        assert_eq!(perm(&nested), 0o700);
        assert_eq!(perm(&nested.join("nested.toml")), 0o600);
        assert_eq!(perm(&other), 0o700);
        assert_eq!(perm(&other.join("keep.txt")), 0o600);
        assert_eq!(perm(&outside), 0o711);
        assert_eq!(perm(&outside.join("secret.txt")), 0o600);
    }

    #[test]
    fn missing_dir_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("usr/lib/sysimage")).unwrap();
        set_mode(root, 0o755);
        let mut cur = root.to_path_buf();
        for component in ["usr", "lib", "sysimage"] {
            cur.push(component);
            set_mode(&cur, 0o755);
        }
        repair_at(root).unwrap();
        assert!(!root.join("usr/lib/sysimage/libdnf5").exists());

        let empty = tempfile::tempdir().unwrap();
        set_mode(empty.path(), 0o755);
        repair_at(empty.path()).unwrap();
        assert!(!empty.path().join("usr").exists());
    }

    #[test]
    fn ownership_checks_skipped_when_not_root() {
        let (tmp, state) = scaffold();
        write_file(&state.join("packages.toml"), b"p\n", 0o640);
        let package = state.join("packages.toml");
        if nix::unistd::geteuid().is_root() {
            nix::unistd::chown(&state, Some(Uid::from_raw(1)), Some(Gid::from_raw(1))).unwrap();
            nix::unistd::chown(&package, Some(Uid::from_raw(1)), Some(Gid::from_raw(1))).unwrap();
            repair_at(tmp.path()).unwrap();
            let dir_meta = fs::symlink_metadata(&state).unwrap();
            let file_meta = fs::symlink_metadata(&package).unwrap();
            assert_eq!((dir_meta.uid(), dir_meta.gid()), (0, 0));
            assert_eq!((file_meta.uid(), file_meta.gid()), (0, 0));
            assert_eq!(perm(&state), 0o755);
            assert_eq!(perm(&package), 0o644);
        } else {
            let dir_meta = fs::symlink_metadata(&state).unwrap();
            let file_meta = fs::symlink_metadata(&package).unwrap();
            assert_ne!(dir_meta.uid(), 0);
            repair_at(tmp.path()).unwrap();
            let dir_after = fs::symlink_metadata(&state).unwrap();
            let file_after = fs::symlink_metadata(&package).unwrap();
            assert_eq!(dir_after.uid(), dir_meta.uid());
            assert_eq!(dir_after.gid(), dir_meta.gid());
            assert_eq!(file_after.uid(), file_meta.uid());
            assert_eq!(file_after.gid(), file_meta.gid());
            assert_eq!(perm(&state), 0o755);
            assert_eq!(perm(&package), 0o644);
        }
    }

    #[test]
    fn group_writable_ancestor_refused() {
        let (tmp, state) = scaffold();
        write_file(&state.join("packages.toml"), b"p\n", 0o640);
        set_mode(&tmp.path().join("usr/lib/sysimage"), 0o775);
        assert!(repair_at(tmp.path()).is_err());
        assert_eq!(perm(&state), 0o750);
        assert_eq!(perm(&state.join("packages.toml")), 0o640);
    }
}
