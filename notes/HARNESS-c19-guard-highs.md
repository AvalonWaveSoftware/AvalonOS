# Harness c19: fix Grok r6 guard and runner HIGHs

## Files changed

- `rust/sc-helper/src/autorun.rs` — H2 fix + unit tests for `/etc/dnf/dnf5-plugins/automatic.conf`.
- `packaging/integrity/autoupdate-guard` — H1 fix: default-UA-prefix fail-closed classification, bounded `/proc/<dnfpid>/environ` reader, and fail-closed pure-bash TOML alias parser.
- `testing/offline/autoupdate-guard-test.sh` — expanded offline fixtures covering UA marker/default/override/empty/unsubstituted, quoted/dotted/unicode/multiline/inline-table aliases, realistic `compatibility.conf`, `XDG_CONFIG_HOME`/`HOME` via environ fixtures, and fail-closed alias/environ error paths.
- `testing/offline/autoupdate-noreboot-gate.sh` — added non-test source check requiring `/etc/dnf/dnf5-plugins/automatic.conf` in the runner, plus positive/negative self-tests.
- `notes/HARNESS-c19-guard-highs.md` — this note.

## Design

### H2: deprecated `/etc/dnf/dnf5-plugins/automatic.conf` in `autorun.rs`

`dnf5` 5.4.9 `AutomaticCommand::pre_configure` loads `/etc/dnf/dnf5-plugins/automatic.conf` after the distribution drop-in (`/usr/share/dnf5/dnf5-plugins/automatic.conf.d/50-avalonos.conf`), allowing that file to override `reboot`, `reboot_command`, or `[base] user_agent` on the runner's own transaction.

`autorun.rs` now defines `DEPRECATED_AUTOMATIC = "/etc/dnf/dnf5-plugins/automatic.conf"` and inspects it inside `config(root)`:
- Opens `dnf5-plugins` relative to the already-validated `etc/dnf` directory descriptor (`/proc/self/fd/<fd>/dnf5-plugins`) with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and `fstat` checks (`uid == owner(root)`, exact mode `0o755`).
- If `dnf5-plugins` does not exist (`NotFound`), continues normally. Any other open/metadata error (symlink, non-directory, wrong owner, group/world-writable) fails closed and refuses the run.
- When `dnf5-plugins` exists and is valid, opens `automatic.conf` via `/proc/self/fd/<plugins_fd>/automatic.conf` with `read_file()` (`O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, `fstat` regular file, `uid == owner(root)`, `nlink == 1`, exact mode `0o644`, 64 KiB cap).
- Missing `automatic.conf` (`NotFound`) is allowed. Existing files are passed through `overrides(&text)?`, which refuses `reboot != never`, any `reboot_command`, any `[base]` section/key (including `user_agent`), and any section/key outside the strict `commands`/`emitters` allowlist.
- Refusal exits non-zero, logs history/status/journal with `result=refused`, and never invokes `dnf5`.

Unit test `deprecated_automatic_conf_checked` covers: absent directory, present directory with absent file, valid safe file, `reboot=when-needed` (refused, logged, zero runner calls), `reboot_command`, `[base] user_agent`, non-allowlisted sections, group-writable file (`0664`), symlink file, group-writable directory (`0775`), and symlink directory.

### H1: UA prefix gating and fail-closed TOML alias scanner in `autoupdate-guard`

1. **Cmdline validation first**: `/proc/<dnfpid>/cmdline` is read once (NUL-separated, capped at 1 MiB / 65536 tokens). Missing, unreadable, empty, NUL-only, unterminated, or oversized cmdlines return `1` and deny unconditionally (even if the parent is `/usr/libexec/avalonos/autoupdate-run`). Explicit `argv0` basename `*automatic*` (`11`) and exact argv token `automatic` (`10`) are classified as automatic.
2. **User-Agent classification (`$1 = ${conf.user_agent}`)**:
   - `avalonos-automatic` -> automatic (`13`).
   - Empty `""`, literal unsubstituted `'${conf.user_agent}'`, extra unexpected args, or any value that does **not** start with the libdnf5 built-in default prefix `"libdnf ("` -> treated as automatic (`14`, fail closed). Thus `--setopt=user_agent=manual`, `--setopt=user_agent=`, or a `[base] user_agent` override to a non-default string cannot bypass the guard.
   - Default-prefix value (`"libdnf ("*`) -> falls back to argv + alias classification.
   - *Offline note*: libdnf5 5.4.9 source/docs are not available offline in this Mac environment; `"libdnf ("` is used per brief and should be verified by the Architect against real `dnf5` 5.4.9 on Fedora 44.
3. **Environment-aware alias directories**:
   - Reads `/usr/share/dnf5/aliases.d`, `/etc/dnf/dnf5-aliases.d`, and the dnf process's user alias directory derived from `/proc/<dnfpid>/environ` (NUL-separated, capped at 1 MiB / 65536 entries, first-match POSIX `getenv()` semantics): `$XDG_CONFIG_HOME/dnf5/aliases.d` if `XDG_CONFIG_HOME` is non-empty, else `$HOME/.config/dnf5/aliases.d` if `HOME` is non-empty, else `/root/.config/dnf5/aliases.d`.
   - Unreadable, missing, unterminated, or oversized `/proc/<dnfpid>/environ`, or a relative `XDG_CONFIG_HOME`/`HOME` path, fails closed (treated as automatic -> deny unless runner).
4. **Fail-closed pure-bash TOML alias parser**:
   - Parses TOML table headers (`[scheduled]`, `['scheduled']`, `["scheduled"]`, `[group.scheduled]`, `['group'.'scheduled']`, escaped quoted keys), dotted key assignments (`group.scheduled.attached_command = ...`), inline tables (`{ ... }`), multiline arrays (as in Fedora's shipped `compatibility.conf`), basic/literal/multiline strings, `\uXXXX`/`\UXXXXXXXX` escapes (with surrogate and range validation), and strips `#` comments before matching.
   - Compares decoded `attached_command` for **exact equality** with `"automatic"` (not substring) and matches dotted alias paths as ordered tokens in `argv[1..]` (e.g. `[group.scheduled]` matches `dnf5 group scheduled` including intervening options).
   - Fails **closed** (treated as automatic -> deny unless runner) on unreadable directories/files, non-regular alias entries, >1024 alias files, files >1 MiB, NUL bytes, non-string `attached_command`, top-level `attached_command = 'automatic'`, or any TOML syntax/escape error.
5. **Authorization gate preserved**: automatic classifications (`10`–`14`) are allowed **only** when `dnf5`'s parent executable is `/usr/libexec/avalonos/autoupdate-run`, parent UID is `0`, and `dnf5`'s `/proc/<pid>/status` UIDs and `/proc/<pid>` owner are all `0`.
6. **Accepted Medium (`dnf5 install automatic`)**: matching any exact argv element `"automatic"` still refuses `dnf5 install automatic` as a deliberate fail-closed tradeoff; intentionally not widened.

## CERT self-check

| Rule | Where | Result |
| --- | --- | --- |
| ENV03-C | `autoupdate-guard` pins `#!/bin/bash -p`, `set -euo pipefail`, `PATH=/usr/sbin:/usr/bin`, `LC_ALL=C`, fixed absolute `/usr/bin/{logger,stat,readlink}`; reads `XDG_CONFIG_HOME`/`HOME` from `/proc/<dnfpid>/environ` | Pass |
| ERR33-C | `autoupdate-guard` checks every open/read/parse return code and fails closed on cmdline, environ, alias directory/file, and TOML errors; `autorun.rs` handles every `Result` with no runtime `unwrap`/`expect`/`panic!` | Pass |
| FIO45-C (Rust) | `autorun.rs` opens `dnf5-plugins` via `/proc/self/fd/<dnf_fd>/dnf5-plugins` (`O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC`) and `automatic.conf` via `/proc/self/fd/<plugins_fd>/automatic.conf` (`O_NOFOLLOW \| O_CLOEXEC \| O_NONBLOCK`) with `fstat` uid/mode/nlink checks | Pass |
| FIO45-C (shell) | `autoupdate-guard` reads `/proc/<pid>/cmdline`, `/proc/<pid>/environ`, `/proc/<pid>/status`, and each alias file once via file descriptors | Deviation (known): bash cannot pass `O_NOFOLLOW` or pin alias files to dnf5's parse or lock `/proc/<pid>` identity across `stat`/`readlink` syscalls; concurrent modification by a privileged actor remains a TOCTOU limitation of an out-of-process shell hook |
| INT30-C / INT31-C / INT32-C | `autoupdate-guard` bounds cmdline and environ reads at 1 MiB / 65536 entries, alias files at 1 MiB and 1024 files, TOML nesting depth at 32, status at 512 lines; `autorun.rs` keeps 64 KiB read cap and checked counts | Pass |
| STR02-C | `autoupdate-guard` compares decoded strings against exact constants (`avalonos-automatic`, `libdnf (`, `automatic`), validates PIDs/UIDs/hex escapes strictly, and logs only fixed literal messages | Pass |
| MSC41-C | Neither `autoupdate-guard` nor `autorun.rs` logs argv, user_agent, environ, or config contents | Pass |
| Rust safety | `rust/sc-helper/src/autorun.rs` adds zero `unsafe` (verified by `rust-no-unsafe-gate.sh`) and zero new crates | Pass |

## SP 800-193 (Protect / Detect / Recover)

- **Protect**: Unauthorized `dnf5 automatic` invocations—including via quoted/dotted/unicode-escaped/XDG aliases or `--setopt=user_agent=` overrides—are blocked at `pre_transaction` (`raise_error=1`) before package modification or boot-baseline refresh. The runner refuses to exec `dnf5` if `/etc/dnf/dnf5-plugins/automatic.conf` sets `reboot != never`, `reboot_command`, `[base]`, or any non-allowlisted key, upholding the Master Chief no-automatic-reboots policy.
- **Detect**: `autoupdate-run` detects unauthorized or tampered `/etc/dnf/dnf5-plugins/automatic.conf` before invoking `dnf5` and records `result=refused` in history, status, and journal. `autoupdate-guard` logs fixed `authpriv.warning` messages on every refusal. Shipped files remain plain RPM-owned (`rpm -V`-verifiable).
- **Recover**: Refused transactions leave the system and boot baseline untouched. Existing `dnf history undo` and `boot-baseline` recovery paths remain unchanged.

## Tests run

- `bash testing/offline/autoupdate-guard-test.sh` — PASS (all static checks + 80+ fixture assertions including UA marker/default/override/empty/unsubstituted, quoted/dotted/unicode/multiline/inline-table aliases, realistic `compatibility.conf`, XDG/HOME environ fixtures, unreadable/oversized/corrupt alias files, `--setopt=user_agent=manual` with alias).
- `bash testing/offline/autoupdate-noreboot-gate.sh` — PASS (including new runner `/etc/dnf/dnf5-plugins/automatic.conf` check and two new negative self-tests).
- `bash testing/offline/rust-no-unsafe-gate.sh` — PASS.
- `bash -n` on `packaging/integrity/autoupdate-guard`, `testing/offline/autoupdate-guard-test.sh`, `testing/offline/autoupdate-noreboot-gate.sh` — PASS.
- `git diff --check` — PASS.
- `testing/offline/run-gates.sh` retains both `autoupdate-noreboot-gate.sh` and `autoupdate-guard-test.sh` registrations.
- **Not run here**: `cargo test` in `rust/sc-helper` (no cargo on Mac) and live Fedora 44 `dnf5` 5.4.9 integration (Architect to verify `cargo test`, real `${conf.user_agent}` default prefix `"libdnf ("`, and live parsing of Fedora 44's `/usr/share/dnf5/aliases.d/compatibility.conf`).

## Residual risks and long-term direction

1. **Deliberate root actor spoofing the default UA prefix**: A root actor can set `[base] user_agent = libdnf (Fedora Linux 44; ...)` in an automatic config file (or via `--setopt`) while invoking an alias. The guard still catches the alias via the fail-closed TOML scanner, unless the root actor races alias file modification (TOCTOU between `dnf5`'s parse and `pre_transaction`) or directly modifies shipped files (`/usr/libexec/avalonos/autoupdate-guard`, `00-avalonos-autoupdate-guard.actions`, or `50-avalonos.conf`), which is detectable via `rpm -V` only when shipped RPM-owned files are modified.
2. **Real `dnf5` 5.4.9 verification required**: Confirm on Fedora 44 that `libdnf5`'s stock `${conf.user_agent}` begins with `"libdnf ("` across CLI `dnf5` and Software Center/PackageKit transactions, and that `/usr/share/dnf5/aliases.d/compatibility.conf` parses cleanly with zero false denials.
3. **Accepted fail-closed Medium**: `dnf5 install automatic` (a package literally named `automatic`) continues to be refused.
4. **Long-term architecture option**: Replacing `dnf5 automatic` with runner-driven `dnf5 upgrade --refresh` / `dnf5 upgrade --security --refresh` (removing `dnf5-plugin-automatic` from the update execution path altogether) would eliminate `automatic.conf` override surfaces, `reboot_command` code paths in `automatic.cpp`, and alias-classification complexity entirely.
