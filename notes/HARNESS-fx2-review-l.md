# HARNESS-fx2-review-l — Fix batch: scripts and test harness

Branch: `harness/fx2-review-l` (changes left uncommitted in `./repo`).

## Changes by finding

### P-L60 (`scripts/sign-rpms.sh`)
- Exported fixed `PATH=/usr/sbin:/usr/bin` and `LC_ALL=C`.
- Stripped trailing slashes and refused symlinks (`[[ ! -L ... ]]`) on both `GNUPGHOME` and `PASSFILE` **before** any `realpath` call.
- Rejected whitespace or `%` (`[[:space:]%]`) in `PASSFILE` both before and after `realpath` resolution so RPM `--define` macro expansion and word-splitting cannot be injected.
- Verified owner of both `GNUPGHOME` and `PASSFILE` matches invoking UID via `stat -c %u --` (without `-L`), while preserving `-d`/mode `0700` (test key home) and `-f`/mode `0600` (`PASSFILE`) checks.

### P-L61 (`testing/offline/install-upgrade-gate.sh`, `testing/offline/fixtures/fedora44.digest`)
- Created `testing/offline/fixtures/fedora44.digest` with placeholder line `sha256:REPLACE_BY_ARCHITECT`.
- Updated `testing/offline/install-upgrade-gate.sh` to read `FEDORA44_DIGEST` from `testing/offline/fixtures/fedora44.digest` (verifying regular non-symlink file and single-line format), validate `AVALONOS_GATE_ALLOW_TAG` (`0` or `1`), fail closed when the placeholder is present unless `AVALONOS_GATE_ALLOW_TAG=1` (printing a warning to stderr when falling back to mutable `registry.fedoraproject.org/fedora:44`), validate real digests strictly against `^sha256:[0-9a-f]{64}$` to form `registry.fedoraproject.org/fedora:44@${FEDORA44_DIGEST}`, and reject malformed digests even if `AVALONOS_GATE_ALLOW_TAG=1`.
- Canonicalized `$work` via `pwd -P` and checked `[[ $work == *','* ]]` so `--mount "type=bind,src=$work,..."` cannot be injected via `TMPDIR`.
- Fixed `verify_hardening` to check `-f`/`! -L`/`-s` on `/run/avalonos/hardening.failed`, use `exit 1` instead of `return 1` inside `bash -c`, and explicitly distinguish `grep` exit `0` (match -> fail), `1` (no match -> continue), and `2`/other (grep error -> print diagnostic and fail closed).

### P-L62 (`testing/vm/sc-polkit-check.sh`)
- Enabled `set -uo pipefail` and exported fixed `PATH=/usr/sbin:/usr/bin` and `LC_ALL=C`.
- Added `check_exec_path` to require an absolute regular non-symlink path (`! -L` and `-f`) owned by `0:0` with mode `0755` via `stat -c '%u %g %a' --` (removed `-L` from `stat`, added group `0` check).
- Added `stop_qanw_proc` (used in both normal teardown and `cleanup` trap) to kill the `qanw` sleep PID, poll `kill -0` until exited (escalating to `SIGKILL` if needed), and `wait` on the `runuser` child process before invoking `userdel qanw`.

### P-I112 (`scripts/avalonos-keys.sh`)
- Updated armored public/private key header checks to use `grep -Eq` with `$'\r'` (`${av_cr}?$`) so CRLF-terminated `-----BEGIN PGP PRIVATE KEY BLOCK-----` lines are refused on both GNU and BSD `grep`, and checked `grep` exit status explicitly (`== 1`) so `grep` error exit `2` fails closed.
- Moved temporary `GNUPGHOME` creation and `gpg --show-keys` into a command-substitution subshell with `trap 'rm -rf -- "$av_gpg_home"' EXIT` and `trap 'exit 1' HUP INT TERM` (plus explicit `chmod -- 700 "$av_gpg_home"`), ensuring cleanup on exit/signals without clobbering any sourcing script's `EXIT` trap.

### QA-L3 (`testing/offline/iso-unowned-test.sh`)
- Exported fixed `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`, checked `mktemp -d` exit status, and quoted `-- "$T"` in the `EXIT` trap.
- Fixed the U6 squashfs fixture block (`sq.img`): cleanly resets `$T/iso`, `$T/sq`, and `$T/sq.img`, creates `$T/sq` with `mkdir -p`, unsets `SOURCE_DATE_EPOCH` when calling `mksquashfs` and captures/reports `mksquashfs` errors instead of swallowing them, falls back to generating a valid 4 KiB SquashFS v4 superblock fixture (`hsqs` magic) via `python3` when `mksquashfs` (`squashfs-tools`) is not installed, and verifies `-s "$T/sq.img"` and `dd` exit status before running `rejectw`.
- Derived `ESP_EPOCH` in `testing/offline/iso-unowned-test.sh` from `SOURCE_DATE_EPOCH` or `git -C "$ROOT" log -1 --format=%ct` (with non-zero fallback `1791756588` only if unset/zero/non-numeric so E1 still tests a non-zero epoch distinct from `check-iso-unowned.sh`'s `0`).

## SEI CERT Self-Check Table

| Rule | Where | Status | Notes |
| --- | --- | --- | --- |
| ENV03-C | `scripts/sign-rpms.sh`, `testing/offline/install-upgrade-gate.sh`, `testing/vm/sc-polkit-check.sh`, `testing/offline/iso-unowned-test.sh` | Pass | Fixed `PATH` (`/usr/sbin:/usr/bin` or `/usr/sbin:/usr/bin:/sbin:/bin`) and `LC_ALL=C` exported; expansions quoted; `scripts/avalonos-keys.sh` is sourced and inherits caller's hardened environment without clobbering caller traps. |
| STR02-C | `scripts/sign-rpms.sh`, `testing/offline/install-upgrade-gate.sh`, `testing/vm/sc-polkit-check.sh`, `scripts/avalonos-keys.sh` | Pass | `PASSFILE` rejects `[[:space:]%]` before/after `realpath`; `FEDORA44_DIGEST` strictly allowlisted (`^sha256:[0-9a-f]{64}$` or exact placeholder); `AVALONOS_GATE_ALLOW_TAG` restricted to `0|1`; `$work` comma-checked; `exec.path` requires leading `/`; CRLF armor lines matched with `$'\r'?$`. |
| ERR33-C | All 5 modified scripts | Pass | `verify_hardening` and `avalonos-keys.sh` explicitly distinguish `grep` exit `0`/`1`/`2` and fail closed on `2`; `install-upgrade-gate.sh` fails closed on placeholder/invalid/missing digest; `iso-unowned-test.sh` checks `mktemp`, `cp`, `mkdir`, `mksquashfs`/Python fixture, `-s "$T/sq.img"`, and `dd` before proceeding; `sc-polkit-check.sh` waits on terminated process before `userdel`. |
| FIO45-C | `scripts/sign-rpms.sh`, `testing/vm/sc-polkit-check.sh`, `testing/offline/install-upgrade-gate.sh` | Deviation (shell limitation) | Shell scripts cannot hold an `O_NOFOLLOW` file descriptor across `stat`/`gpg`/`rpmsign`/`podman` calls. Mitigated by refusing `-L` before `realpath` (including trailing-slash normalization) in `sign-rpms.sh`, refusing `-L` and removing `stat -L` in `sc-polkit-check.sh`, refusing `-L` on `fedora44.digest` and `/run/avalonos/hardening.failed`, and verifying owner UID/GID with `stat -c`. |
| FIO01-C | `scripts/sign-rpms.sh`, `testing/vm/sc-polkit-check.sh`, `scripts/avalonos-keys.sh` | Pass | Owner verified via `stat -c %u` against `$(id -u)` (`sign-rpms.sh`) and `stat -c '%u %g %a'` against `0 0 755` (`sc-polkit-check.sh`); `PASSFILE` mode `0600` and test `GNUPGHOME` mode `0700` preserved; temporary `GNUPGHOME` in `avalonos-keys.sh` created via `mktemp -d` with explicit `chmod -- 700` and removed via `EXIT`/signal trap. |

## NIST SP 800-193 Notes

No boot, kernel, GRUB, or boot-baseline runtime code was modified in this batch. The hardening checks in `testing/offline/install-upgrade-gate.sh` (`verify_hardening`) were tightened to fail closed on `grep` exit `2` so boot-baseline/hardening verification errors cannot silently pass.

## Verification Performed (Mac host)

- `bash -n` passed on all 5 modified scripts.
- `bash testing/offline/sc-polkit-check-parse-test.sh` passed (`PASS: exec.path annotation formats`).
- Isolated behavioral tests verified:
  - `install-upgrade-gate.sh`: fail-closed on placeholder digest, invalid `AVALONOS_GATE_ALLOW_TAG` rejection, warning + `$work` comma rejection + temp cleanup under `AVALONOS_GATE_ALLOW_TAG=1`, invalid digest rejection even when `AVALONOS_GATE_ALLOW_TAG=1`, and `verify_hardening` handling of `grep` exit `0`, `1`, and `2`.
  - `avalonos-keys.sh`: CRLF private-key armor refusal, CRLF public-key match, and subshell `EXIT` trap cleanup without overwriting a caller's `EXIT` trap.
  - `sign-rpms.sh`: symlink refusal (including trailing slash) before `realpath`, and whitespace/`%` rejection in `PASSFILE`.
  - `iso-unowned-test.sh`: minimal SquashFS v4 96-byte superblock + 4096-byte `hsqs` fixture generation.
  - `sc-polkit-check.sh`: sourcing cleanly, symlink refusal in `check_exec_path`, and waiting on killed background process.

## Gaps

1. **External `isogates` script with `SOURCE_DATE_EPOCH=1797092391` (QA-L3):** Neither `1797092391` nor any `isogates` script exists anywhere in `./repo` or its git history (`git log --all -S 1797092391` and repo-wide grep returned no matches). That pinned timestamp appears to live in an external host/CI runner script outside this repository. All in-repo ISO/RPM build scripts (`scripts/build-iso.sh`, `scripts/build-rpms.sh`, `scripts/build-updates-img.sh`, `scripts/make-docs-tarball.sh`) already derive `SOURCE_DATE_EPOCH` from the environment or `git -C "$ROOT" log -1 --format=%ct`, and `testing/offline/iso-unowned-test.sh` was updated to derive `ESP_EPOCH` the same way.
2. **Placeholder Fedora 44 digest (P-L61):** `testing/offline/fixtures/fedora44.digest` intentionally holds `sha256:REPLACE_BY_ARCHITECT` as briefed. The architect must replace it with a verified Fedora 44 digest before running `install-upgrade-gate.sh` without `AVALONOS_GATE_ALLOW_TAG=1`.
3. **Linux/Fedora runtime execution:** Because this Mac harness lacks GNU `stat`/`realpath`, `gpg`, `podman`, `xorriso`, `mksquashfs`, and a root Fedora 44 VM, full end-to-end runs of `sign-rpms.sh`, `test-key-input-test.sh`, `install-upgrade-gate.sh`, `iso-unowned-test.sh`, and `sc-polkit-check.sh` must still be executed on the Fedora 44 build/test host.
