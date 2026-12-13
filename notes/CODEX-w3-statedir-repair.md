# w3-statedir-repair

Replaced recursive state-directory creation with leaf-only creation and validation of existing parents. Existing directories with loose or special permission bits are repaired to 0700 through an opened, no-follow directory descriptor. Both baseline and recovery use the same helper for state and runtime directories. Added tests for creation, repair, symlink and file refusal, and wrong ownership; adjusted the fixture to supply the runtime parent.

CERT self-check: POS35-C and FIO15-C: reject symlinks and non-directories, require the expected ownership, and use O_NOFOLLOW on the leaf. FIO32-C and ERR33-C: check filesystem operations and propagate errors. FIO45-C: recheck type and ownership on the opened descriptor and change permissions on that descriptor rather than following the leaf pathname. Parent components are checked without following symlinks and must already exist and have the expected owner.

Gaps: Cargo is unavailable on this machine, so the Rust tests and compilation could not be run. Parent component checks and later operations on the directory still use pathnames; they are not an openat-based directory traversal and do not protect against concurrent replacement of an otherwise trusted parent. Tests use the current user's UID and GID for temporary directories; production requires UID and leaf GID 0.
