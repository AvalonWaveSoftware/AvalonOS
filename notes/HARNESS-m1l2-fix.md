# m1l2-fix — recheck findings on the m1l batch

Fixes the three Medium findings and the one Low finding in `docs/CODEX-RECHECK-m1l.md`. No new crates, no `unsafe`, no polkit weakening (`auth_admin` stays), no commit.

## M1 — libdnf5 `%post` repair (`packaging/rpm/avalonos.spec`)

`%post software-center` still repairs only `/usr/lib/sysimage/libdnf5`, and only after `test -d` and `test ! -L`. It then `cd -P` into that directory and works on `.` and on names from `find -P . -xdev -maxdepth 1 -type f` in that same working directory. A directory entry swapped for a symlink after `cd -P` cannot redirect `.`.

- Directory: `stat -c '%u:%g' -- .`, then `chown -h root:root -- .` only when the owner is not `0:0`, then `chmod 0755 -- .`.
- Files: one `find -P . -xdev -maxdepth 1 -type f ! -perm 0644 -exec chmod 0644` pass (no separate check-then-chmod). `chown -h root:root` runs only for relative names that same `find . -maxdepth 1 -type f` produced and whose `stat` owner is not root.
- No `-R`, no `find -L`/`-H`, no recursion, no other `/usr/lib/sysimage/` path, no `/var/lib/dnf`, no group/world-writable mode.
- Each repair failure is logged to stderr and `logger -t avalonos-software-center` and falls back so the transaction still succeeds.

Residual (not closed): after `find` has classified a name as a regular file, a later `chmod` of that pathname can still follow a symlink swapped into that name. Closing that would need `fchmod` on an `O_NOFOLLOW` descriptor, which this `%post` does not have. The directory is root-only writable. An attacker who can win that race is already root.

## M2 — batched Settings apply and reset

`autoupdate-set` / `autoupdate-reset` with `docs_always` still change the mode first (that is the order the failure-injection tests describe), then the docs file. If the docs step fails, the helper restores the previous mode, the AvalonOS timer, and the previous docs bytes, then checks that restore. The result carries `mode`, `timer_enabled`, `docs`, `mode_result`, and `docs_result` (`ok`, `restored`, `unchanged`, `rollback-failed`, or `failed`). Scan findings are not returned and not logged.

- A failure inside `change()` (it already rolls itself back) is reported as that part unchanged, not as a docs failure.
- `reset()` does not roll back on its own. The batched path restores the previous mode and timer when that previous mode was readable. A tampered symlink is not written back; the reported mode is the mode actually left behind.
- Docs history can be failed in tests with a `cfg(test)` thread-local, so the mode history line can succeed and the docs history line can still fail.
- Settings reloads each part from that result. A failure that does not name the parts still clears both to unknown. Confirmed mode-only calls are unchanged.

Stock timers that `reset` disables are not re-enabled by the rollback. `restore()` never did that.

## M3 — `testing/offline/dnf5-sysimage-umask-gate.sh`

The static check now requires the `test ! -L` guard, `cd -P`, `chmod 0755 -- .`, `chown -h` on `.` and on relative `find -P . -xdev -maxdepth 1 -type f` names, `stat -c %u:%g`, literal `|| :` on every repair command, and no chmod/chown/find of the absolute directory. `spawn_with_umask` in `core.rs` and `readonly.rs` must hold the mutex and `UmaskGuard` across `.spawn()`, and every production `.spawn()` / `Command::new` in those files must go through that function. `lib.rs` `id`/`getent` spawns stay as they were (they run before the helper umask); the gate still requires umask 077 there.

`--negative-control` keeps the old empty-scriptlet and `chown -R` cases, then copies the real tree and rejects: the umask guard line removed, an extra unguarded `.spawn()`, `touch` outside the symlink guard, repair commands with `|| true` instead of `|| :`, and the `test ! -L` guard removed.

The simulated repair includes a chmod stub that swaps the directory for a symlink on the first call (the held inode must become 0755 and the outside tree must not) and a chown stub that swaps a relative file for a symlink to a secret (every file chown must be `-h`; the secret mode and owner stay put). Mode reads try GNU `stat -c` and then BSD `stat -f`. Real `chown` ownership is checked only when the test uid is 0; otherwise the gate prints `skip: real ownership checks require root` and continues. A chmod that exits 1 is logged and the scriptlet still exits 0.

## Low — uncertain RPM commit

`Command::Commit` sends `Reply::RpmError` after `result.ok == false` and after any commit error other than `AuthorizationDenied`, then `Finished`. `fail_rpm` clears the rows and the selection and sets `RpmState::Failed`, so the summary says update state unknown instead of a stale Loaded count. A confirmed pre-transaction denial (`AuthorizationDenied`, including the fake backend's denial before it removes packages) does not send `RpmError`; Loaded rows stay valid because the transaction did not start. A generic error such as "No pending preview" is treated as unknown, not as a denial.

## Validation

Ran on this host:

- `bash -n testing/offline/dnf5-sysimage-umask-gate.sh`
- `testing/offline/dnf5-sysimage-umask-gate.sh` — 15 ok, 0 failed (real ownership skipped: uid 1000)
- `testing/offline/dnf5-sysimage-umask-gate.sh --negative-control` — passed, including the unmutated copy and all five mutations
- `testing/offline/rust-no-unsafe-gate.sh` — PASS

`cargo` and `rustc` are not installed here, so `cargo test` for `sc-helper` and `software-center` was not run. Those tests were written against the existing helpers (`Fake`, `ScanCtl` exit status 2, `FAIL_DOCS_HISTORY`, worker reply order) and still need a Fedora toolchain pass.
