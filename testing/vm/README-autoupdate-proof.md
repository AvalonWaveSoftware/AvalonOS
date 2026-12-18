# AvalonOS 0.4.5 Automatic-Updates VM Proof (`run-autoupdate-proof.py`)

`testing/vm/run-autoupdate-proof.py` is a headless, stdlib-only Python 3 QEMU/KVM proof driver that validates AvalonOS 0.4.5 Software Center "Update all" (under a `dnf-config-scan` rc `1` warning) and automatic updates in both `security` and `all` modes on a single UEFI virtual machine, proving that:

1. On a throwaway copy of the fresh-booted disk (`update-all-fresh.qcow2`, deleted afterwards), Software Center "Update all" (`/usr/bin/pkexec /usr/libexec/avalonos/sc-update-all update-all-plan` followed by `update-all`) succeeds under a `dnf-config-scan` warning (`scan_rc=1`), requires polkit administrator authentication (`org.avalonos.softwarecenter.update-all`, `auth_admin`), records an `update-all` `result: ok` history entry, passes `boot-baseline verify` (`rc=0`), and never triggers an automatic reboot.
2. Switching automatic update modes (`off -> security` and `security -> all`) requires polkit administrator authentication (`auth_admin`) through `/usr/bin/pkexec /usr/libexec/avalonos/sc-autoupdate autoupdate-set`.
3. Unattended execution of `avalonos-autoupdate.service` applies updates (including kernel `7.3.8-200.fc44`) and refreshes the boot integrity baseline (`boot-baseline verify` rc `0`).
4. **Automatic updates never reboot the system**: `boot_id` and `journalctl --list-boots` stay unchanged, `uname -r` stays on `6.19.10-300.fc44`, `dnf5 needs-restarting -r` exits `1`, and `/run/avalonos-autoupdate/status.json` records `reboot_pending: true`.
5. After an explicit manual reboot (`sudo systemctl reboot`), the VM boots cleanly into kernel `7.3.8-200.fc44` with `greetd` active, `/run/avalonos/hardening.verified` valid, no `/run/avalonos/hardening.failed`, and `boot-baseline verify` rc `0`.

The driver runs completely headless (`-display none`), never invokes `sudo` on the host, and uses fixed absolute tool paths (`/usr/bin/qemu-system-x86_64`, `/usr/bin/qemu-img`, `/usr/sbin/mke2fs`, `/usr/sbin/debugfs`, `/usr/bin/openssl`).

## Host Prerequisites (Fedora)

- Unprivileged read/write access to `/dev/kvm` (e.g. host user in `kvm` group; the script never calls `sudo`).
- Installed host tools:
  - `/usr/bin/qemu-system-x86_64`
  - `/usr/bin/qemu-img`
  - `/usr/sbin/mke2fs`
  - `/usr/sbin/debugfs`
  - `/usr/bin/openssl`
  - `/usr/bin/socat`
- OVMF UEFI firmware installed in one of the standard Fedora paths (`/usr/share/OVMF/OVMF_CODE_4M.fd` or `/usr/share/edk2/ovmf/OVMF_CODE.fd`, with matching `OVMF_VARS*.fd`).
- Python 3 (standard library only; no third-party packages).
- Network access from the guest (via QEMU user-mode NAT) to the Fedora 44 repository for the PREP downgrade step (`kernel-core-6.19.10-300.fc44`).

## Kit Layout (`--kit`)

By default `--kit` is the directory containing `run-autoupdate-proof.py`. It must contain:

```text
<kit>/
  iso/f/AvalonOS-netinst-x86_64-TEST.iso
  boot/f/vmlinuz
  boot/f/initrd.img
  boot/f/cmdline.txt
  # Required only when --upgraded-040 is passed:
  iso/v040/AvalonOS-netinst-x86_64-TEST.iso
  boot/v040/vmlinuz
  boot/v040/initrd.img
  boot/v040/cmdline.txt
```

Each run draws a new password with `secrets.token_urlsafe(24)` and keeps it only in memory. The guest user `qa` is created from a per-run `AVTESTSEED` image that carries a SHA-512 crypt (`$6$`) hash and no plaintext. That image is mode `0600`, lives in a private temp directory outside `--out`, is not listed in `SHA256SUMS`, and is shredded at the end of the run. The driver still types that password with QMP `send-key` for the first-boot TUI, the VT2 login, `sudo -v`, and the mode `pkexec` prompt on VT2. It also still places the password on the per-boot AOSPROOF image as `0600` `qa`-owned `*.pw` files for `pkexec-pty-driver.py` and `sc-ui-pty-driver.py`. Those drivers delete each file after reading it. The host shreds the proof image and any leftover `*.pw` file (overwrite with zeros, then unlink) at the end of each step and again at the end of the run, before the artifact scan. Evidence text read back from the proof image is passed through `mask_secret`. The password is never placed in process `argv`, environment variables, or guest scripts.

If the per-run seed image is omitted, QEMU is not started. The kit is not a password source: `seed/pw.txt` and a static `seed/seed.img` are not required.

## Local Repository Layout (`--repo-dir`)

TEST and release builds use the same production HTTPS URL. The driver creates a two-day throwaway TEST CA and server certificate, then serves the local repository with TLS 1.2 or later on `127.0.0.1:18443`. QEMU guest forwarding spawns `/usr/bin/socat STDIO TCP:127.0.0.1:18443` per connection from `10.0.2.100:443`. TLS handshakes run in request threads with a 30-second timeout. The read-only server supports HEAD and single byte ranges, including signatures. During manual PREP, the guest installs the TEST CA into its trust anchors and adds a TEST-ONLY `/etc/hosts` entry for `avalonwavesoftware.github.io`; it probes the production HTTPS path with `curl` and records the return code in PREP evidence. These trust and hosts changes are only for the proof VM. The RPM repository URL and the DNF configuration scanner remain unchanged.

The private keys are generated under a mode 0700 `<out>/tls` directory with mode 0600 and removed after the server loads them. The public `tls/ca.pem` is retained as evidence. The output directory must not already contain `tls`.

The repository at `--repo-dir` must contain signed `kernel*-7.3.8-200.fc44*` packages and `repodata/updateinfo.xml` with a security advisory covering them. Either directory layout is accepted:

- **Webroot layout (recommended):** `<repo-dir>/repo/44/x86_64/repodata/repomd.xml`
- **Flat repository layout:** `<repo-dir>/repodata/repomd.xml` (automatically mapped at `/AvalonOS/repo/44/x86_64/`)

## Usage

```bash
python3 testing/vm/run-autoupdate-proof.py \
  --kit /path/to/vm-proof-kit \
  --repo-dir /path/to/test-repo-root \
  --out /path/to/output-dir \
  --install-timeout 3600
```

### Options

| Flag | Default | Description |
| --- | --- | --- |
| `--kit DIR` | Script directory | Path to the VM proof kit (`iso/f`, `boot/f`). |
| `--repo-dir DIR` | Auto-detected in `--kit` | Local HTTPS repository served on `127.0.0.1:18443`. |
| `--out DIR` | `<kit>/out-autoupdate-<timestamp>` | Output directory for evidence, screenshots, `RESULT.json`, and `SHA256SUMS`. |
| `--install-timeout SEC` | `3600` | Timeout in seconds for the fresh UEFI installation (1–86400). |
| `--keep-disks` | off | Retain `*.qcow2` disk images after the run (deleted by default). |
| `--upgraded-040` | off | Optional separate VM scenario: install 0.4.0 TEST ISO (`iso/v040`, `boot/v040`), enable 0.4.5-b test repo (`gpgcheck=1`, `repo_gpgcheck=1`), CLI-upgrade `avalonos*`, reboot, verify Software Center Updates count == root `dnf5 check-update` count (answering the Option 2 `org.avalonos.softwarecenter.update-list` polkit prompt on initial load), drive UI Update all (`U` + confirm + `org.avalonos.softwarecenter.update-all` polkit prompts), and assert `/usr/lib/sysimage/libdnf5` dir `0755` / direct files `0644` owned `root`. Root `dnf5 -q repolist --enabled` and `dnf5 -q check-update` run with stdin from `/dev/null` under `/usr/bin/timeout` (`U040_CU_TIMEOUT`, 600 s); non-root CLI parity is intentionally omitted per diag-045g (unprivileged `dnf5 check-update` hits an OpenPGP key-import prompt because AvalonOS never imports repo keys). The host waits `U040_PRE_HOST_TIMEOUT` and `U040_POST_HOST_TIMEOUT` (`2 * U040_CU_TIMEOUT + 300`) for `UPG_PRE.done` and `UPG_POST.done`. A timed-out, failed, or otherwise unverified guest script on VT2 locks that VM's credentials, so the post-check `sudo` is skipped and the step stays FAIL with `post-check skipped: credentials locked`. Screendumps and powerdown still run. |
| `--u040-diag` | off | With `--upgraded-040`, collect cache permissions, configuration, update and daemon evidence before the UI run. A second root script conditionally runs `chmod -R go+rX /var/cache/libdnf5` as an experiment and repeats the probes. Results are saved separately in `evidence-upgraded-040-diag.txt`; they add no verdict checks. Each script has a 1500-second host timeout; a failed script locks credentials and is recorded as a step error. Use only on the disposable proof VM. |
| `--stock-units` | off | Optional main-VM step: verify AvalonOS drop-ins refuse both `dnf5-automatic.service` and `dnf-automatic.service` in mode `off`, then run each unit separately in `security` and in `all`. |
| `--autoupdate-avalonos-repo` | off | Optional throwaway-disk check: mode `all` upgrades a bumped package from repo `avalonos`, and an unreachable `avalonos` repo fails with `AVALONOS_AUTOUPDATE_FAIL` naming that repo. |
| `--scan-only DIR` | | Read one password from stdin and scan `DIR` for it. Does not need the kit or QEMU. Exit `1` on a hit or an unreadable walk, exit `2` on usage. |
| `--avalonos-bump-repo-dir DIR` | `<kit>/repo-avalonos-bump` or `--repo-dir` | Optional separate local HTTPS vmrepo directory served during `--autoupdate-avalonos-repo`. |
| `--avalonos-test-pkg PKG` | Auto-detected | Optional package name expected to upgrade from repo `avalonos` during `--autoupdate-avalonos-repo`. |

Optional validated environment overrides: `VM_MEM` (MiB, default `4096`, range `1024..65536`), `VM_BOOT_WAIT` (seconds, default `150`, range `10..900`).

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All proof steps passed and the plaintext scan found no password. |
| `1` | One or more proof steps failed, or the plaintext scan failed (see `RESULT.json` and `evidence-*.txt`). |
| `2` | Missing host tool, OVMF firmware, `/dev/kvm` access, required kit/repo file, invalid arguments, or bad `--scan-only` usage. |

## Proof Flow

1. **`fresh_install` + `fresh_boot`**: Installs the TEST ISO (`iso/f`) onto a fresh 40 GiB UEFI disk (`autoupdate-uefi.qcow2`). A QEMU exit of 0 is not enough. The host then reads that disk read-only with `qemu-img` and `debugfs` (no root, sudo, libguestfs, or nbd) and passes the step only when `root/avalonos-nochroot.log`, `root/avalonos-post.log`, `root/avalonos-hw-post.log`, and `root/avalonos-final-post.log` are regular files, `avalonos-post.log` contains the line `AvalonOS packages installed`, and `lib/avalonos/hardening.ok` on the var LV is a regular file, mode `0600`, uid 0, and nonempty. Any miss, symlink, or unreadable metadata fails the step, and later boots of that disk do not run. The same check gates the 0.4.0 install inside `upgraded_040`. On success the runner drives first-boot TUI on VT1 (`qa` + GRUB password; root remains locked), collects base evidence (`evidence-fresh.txt`), and captures `greeter-fresh.png`.
2. **`update_all` (throwaway copy of the fresh-booted disk)**:
   - Converts `autoupdate-uefi.qcow2` to `<out>/update-all-fresh.qcow2` (with a 900 s timeout on `qemu-img convert`, and copies UEFI NVRAM to `update-all-VARS.fd`) so the live upgrade cannot alter the kernel/package state needed by the `prep_*` and `mode_*` steps. Both throwaway files and any remaining proof password files are deleted in a `finally` block (including on conversion timeout, failure, or unexpected exceptions) and covered by `cleanup_qcow2_disks`; any failure to unlink any throwaway or secret artifact is preserved across normal and exceptional paths, fails the `throwaway disk/VARS cleaned up` check, and names the affected artifact in both `evidence-update-all.txt` and `RESULT.json`.
   - Boots the throwaway copy headless with `-no-reboot` and the same guestfwd/TLS setup, runs `tls.sh`, and records `boot_id_before`, `list_boots_before`, and the initial stock `/usr/libexec/avalonos/dnf-config-scan --diagnose` once (`UA_STOCK_SCAN.*`, never overwritten). The host checks that the initial stock scan exited `0` or `1` before planning or remediation; an initial `rc >= 2` fails closed immediately (and the remediation script independently refuses to run unless the initial stock scan exited `0` or `1`).
   - Runs `/usr/bin/pkexec /usr/libexec/avalonos/sc-update-all update-all-plan` through a stdlib-only guest-side Python 3 PTY driver (`pkexec-pty-driver.py`, no shell, argv list) as user `qa` on VT2, with `{}` redirected on stdin and polkit's textual agent prompting on the new controlling PTY. The driver verifies that PTY output contains the exact `==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====` line followed by a trailing `Password:` prompt within 60 s (failing closed and killing `pkexec` if not seen or if another action ID appears). Only after seeing the verified prompt does the driver write `<NAME>.waiting`, hold while the host captures the prompt screendump and sends a non-secret Enter ack (the host never types the password for `update_all`), remove `<NAME>.waiting` right before writing the password once from the `0600` `qa`-owned proof file (deleted immediately after reading), and read until bounded exit while redacting the password from all output and the saved PTY transcript. If the plan is empty, a test-only root script bounded by a 420 s overall deadline (inside a 900 s host wait deadline) downgrades one small harmless installed package from the configured repos (recording which package and NEVRAs) and re-plans.
   - Records a separate post-remediation scan (`scan_after_remediation`) without overwriting `stock_dnf_config_scan`. Only if both the initial stock scan and post-remediation scan returned `rc=0`, creates a temporary test-only WARN drop-in under `/etc/dnf/repos.override.d/99-avalonos-proof-warn.repo`, flags `TEST-ONLY fixture: forced WARN finding` in both the `evidence-update-all.txt` header and the `fixture` section, records the fixture scan in `dnf_config_scan`, and removes the drop-in afterwards. Also records the `history.jsonl` line count before the transaction (`history_before`).
   - Extracts the reviewed `detail` plan object and runs `/usr/bin/pkexec /usr/libexec/avalonos/sc-update-all update-all` with that plan JSON on stdin through the same PTY driver, capturing `pkexec-prompt-update-all.png` while the driver is waiting at the verified prompt.
   - Evaluates that the successful `update-all` result's own `detail.scan` verdict is `"warn"` (matching `rust/sc-helper/src/updateall.rs`), that `history.jsonl` grew by exactly one record (`history_after == history_before + 1`), that the newly appended `update-all` `result: "ok"` history entry carries the matching `plan` and `outcome` (including `outcome.scan == "warn"`), and that the redacted `prompt_transcript` section confirms the exact `org.avalonos.softwarecenter.update-all` action line and `Password:` prompt.
   - Collects `evidence-update-all.txt` (`boot_id_before`/`after`, `list_boots_before`/`after`, `stock_dnf_config_scan`, `scan_after_remediation`, `fixture`, `dnf_config_scan`, `pkexec_prompt`, `prompt_transcript`, `plan_rc`, `plan_json`, `plan_stderr`, `plan_packages`, `update_rc`, `update_json`, `update_stderr`, `history_before`, `history_after`, `history_tail`, `journal`, `last_x`, `needs_restarting`, `boot_baseline`) and captures `final-update-all.png`, then shuts down the throwaway VM via QMP `system_powerdown`.
   - Reported in `RESULT.json` as step `update_all`. A failure in `update_all` is recorded in `RESULT.json` (and makes `overall` `FAIL`), while subsequent `prep_security` and per-mode steps still run against the untouched fresh disk.
3. **`prep_security` (manual setup, not part of the automatic proof)**: Boots the VM, installs `kernel-core-6.19.10-300.fc44`, `kernel-modules-core-6.19.10-300.fc44`, and `kernel-modules-6.19.10-300.fc44` from the Fedora repo, sets `6.19.10-300.fc44` as default with `grubby`, performs a manual reboot, confirms `uname -r` is `6.19.10-300.fc44`, removes the non-running `kernel*-7.3.8-200.fc44*` packages, verifies `/usr/libexec/avalonos/boot-baseline verify` rc `0`, and powers off.
4. **`mode_security` + `post_reboot_security`**:
   - Boots into `6.19.10-300.fc44`, logs into VT2 as `qa`, clears the VT, and invokes:
     ```bash
     printf '%s' '{"mode":"security"}' | /usr/bin/pkexec /usr/libexec/avalonos/sc-autoupdate autoupdate-set
     ```
   - Before the call, a root proof-disk script records the link, all three timer enablement states and return codes, package query, and history tail. Afterward it records those states again, helper stderr, timer status, relevant journal entries and curl diagnostics for both metadata files. A failed set is checked for restored link and timer states and exactly one appended failed history record; the update service is not started on that failure.
   - Captures `pkexec-prompt-security.png` while `pkttyagent` is awaiting admin authentication, then enters the test password.
   - Runs a root guest script (via `sudo`) that records `boot_id`, `uname -r`, `rpm -q kernel-core`, `readlink /etc/dnf/automatic.conf.d/50-avalonos-autoupdate.conf`, `systemctl is-enabled avalonos-autoupdate.timer`, and `journalctl --list-boots` before; runs `systemctl start avalonos-autoupdate.service`; and records exit status, `journalctl -b -u avalonos-autoupdate --no-pager`, `boot_id` after, `last -x reboot shutdown | head`, `journalctl --list-boots` (full and `tail -3`), `dnf5 needs-restarting -r`, `/run/avalonos-autoupdate/status.json`, `tail -n 3 /var/lib/avalonos/software-center/history.jsonl`, `rpm -q kernel-core`, `boot-baseline verify`, `/run/avalonos/hardening.failed` absence, and any user-notifier journal lines.
   - Because QEMU runs with `-no-reboot` during this stage, any unexpected automatic reboot exits the VM immediately and fails the proof.
   - Issues an explicit manual reboot (`sudo systemctl reboot`), waits for clean exit, then runs `boot_and_check(first_boot=False)` verifying `greeter-post-security.png`, `hardening.verified`, `boot-baseline verify` rc `0`, and booted kernel `7.3.8-200.fc44`.
5. **`prep_all` (manual setup, not part of the automatic proof)**: With `6.19.10-300.fc44` still installed, sets it as the default kernel with `grubby`, manually reboots, confirms `6.19.10-300.fc44` is running, removes `kernel*-7.3.8-200.fc44*`, verifies `boot-baseline verify` rc `0`, and powers off.
6. **`mode_all` + `post_reboot_all`**: Repeats step 4 with `{"mode":"all"}` (proving `security -> all` also requires polkit admin authentication, saving `pkexec-prompt-all.png`, `evidence-autoupdate-all.txt`, `evidence-post-all.txt`, and `greeter-post-all.png`).

### Optional 0.4.5-b Proof Steps

All existing steps above keep their exact default order and behaviour when no optional flags are passed. Selecting any of the flags below adds the corresponding step(s) to `RESULT.json` and writes per-step evidence, screenshots, and JSON verdicts (`verdict-*.json`):

- **`--autoupdate-avalonos-repo` (`autoupdate_avalonos_repo`)**: Runs on a throwaway copy of the fresh-booted disk (`avalonos-repo-fresh.qcow2`, deleted in `finally`). Serves `--avalonos-bump-repo-dir` (or `<kit>/repo-avalonos-bump` / `--repo-dir`) over the local HTTPS vmrepo, verifies `[avalonos]` keeps `gpgcheck=1`/`repo_gpgcheck=1`/`sslverify=1`, prepares a bumped test package in repo `avalonos`, switches mode to `all` via `pkexec-pty-driver.py`, and runs `avalonos-autoupdate.service`. While the repo is still reachable, the guest records `dnf5 repoinfo` (`skip_if_unavailable=1`, bounded) into `effective_url`, `baseurl`, `metalink`, and `hosts_line`, then runs `dnf5 clean metadata --repo=avalonos`. The host then makes the repository unreachable and the guest cleans metadata again and probes with `/usr/bin/timeout` and `dnf5 repoquery`. PASS requires both metadata cleans to exit 0, the effective URL and hosts line to be the controlled `avalonwavesoftware.github.io` / `10.0.2.100` repo (no static baseurl fallback), a probe exit other than 0 or 99, `AVALONOS_AUTOUPDATE result=ok mode=all` or `mode=security` (or the legacy `AVALONOS_AUTOUPDATE_OK` token) on the reachable run, and `AVALONOS_AUTOUPDATE_FAIL step=update` with reason `metadata-refresh-refused` or `avalonos-repository` (or the legacy structured `repo=avalonos` / `repository=avalonos` form) on the unreachable run. The probe sets both global and avalonos-specific `skip_if_unavailable=0`; the controlled URL and avalonos-only probe independently establish attribution. `failed refreshing 'avalonos'` does not count.
- **`--stock-units` (`stock_units`)**: Runs on the main VM after `post_reboot_all`. Verifies `systemctl cat` for `dnf5-automatic.service` and `dnf-automatic.service` loads `/usr/libexec/avalonos/autoupdate-run --stock-unit`. An absent unit (`systemctl cat` fails) is recorded as `*_unit_rc=absent` and does not fail that unit's checks. Mode `off` starts both units and requires refusal (`reason=stock-unit`, `mode=off`) plus a fail-closed DNF history check: `dnf5 history list` before and after must both exit 0, both snapshots must be valid Fedora 44 history text (or empty), the snapshots must be identical, and the first transaction ids must match. Non-empty history stderr fails the check. Mode `security` then runs `dnf5-automatic.service` (`su-run-sec.sh`) and, separately, `dnf-automatic.service` (`su-run-sec-dnf.sh`). Mode `all` runs `dnf-automatic.service` (`su-run-all.sh`) and, separately, `dnf5-automatic.service` (`su-run-all-dnf5.sh`). Each of those runs is still `sudo bash` on VT2 after `sudo -v`. Each present unit must exit 0 with runner journal, status, and history recorded.
- **`--upgraded-040` (`upgraded_040`)**: Boots a separate UEFI VM (`upgraded-040-uefi.qcow2`) from `<kit>/iso/v040/AvalonOS-netinst-x86_64-TEST.iso` and `<kit>/boot/v040/*`, drives first-boot TUI, connects to the kit's 0.4.5-b test repo (`gpgcheck=1`, `repo_gpgcheck=1`, test key), upgrades `avalonos*` packages to `0.4.5` via the CLI, and reboots. After reboot, captures root `dnf5 -q repolist --enabled` and root `dnf5 -q check-update` (non-root CLI parity is dropped per diag-045g because unprivileged `dnf5 check-update` uses `~/.cache/libdnf5` and stops at the OpenPGP key-import prompt; AvalonOS intentionally never imports keys), launches `/usr/bin/avalonos-software-center` headless on VT2 through `sc-ui-pty-driver.py`, waits for and verifies the Option 2 `org.avalonos.softwarecenter.update-list` polkit prompt (`UPG_LIST` / `UPG_LIST.pw`, `auth_admin_keep`), asserts the Software Center Updates tab count matches root `dnf5 check-update`, drives Update all through the UI (`U` -> Review -> `Tab` -> `Enter` confirm, verifying `UPG_PLAN` and `UPG_APPLY` polkit prompts against `org.avalonos.softwarecenter.update-all` using `0600` per-call password files deleted on read), captures all eight QEMU screendumps (`upgraded-040-polkit-list.png`, `upgraded-040-updates-before.png`, `upgraded-040-polkit-plan.png`, `upgraded-040-review.png`, `upgraded-040-confirm.png`, `upgraded-040-updates-during.png`, `upgraded-040-result.png`, `upgraded-040-updates-after.png`), and fails the step if any one of them is missing, including the list and plan prompts. It asserts UI success + `history.jsonl` `update-all` `result: ok`, post-run root `dnf5 check-update` 0 pending (`post_root_rc == 0`), and verifies `/usr/lib/sysimage/libdnf5` is `0755` owned `root:root` and every direct file under it is `0644` owned `root:root`. The pre-check and post-check root `dnf5 -q repolist --enabled` and `dnf5 -q check-update` commands take stdin from `/dev/null` and run under `/usr/bin/timeout` for `U040_CU_TIMEOUT` seconds (600). Each records its exit status (124 means the bound fired) and the last 40 stderr lines. A missing or timed-out rc fails the step. The host waits `U040_PRE_HOST_TIMEOUT` and `U040_POST_HOST_TIMEOUT` (`2 * U040_CU_TIMEOUT + 300` seconds) for `UPG_PRE.done` and `UPG_POST.done`. If the pre-check or any other guest script leaves VT2 unverified, the driver locks credentials on that VM and does not type a password for `u040-post.sh`; the original error is kept and `post-check skipped: credentials locked` is appended. The screendump and QMP powerdown still run. Repository configuration in the guest is not disabled or rewritten by these bounds.

## Script delivery and diagnostics

Before a mode switch, root `mode-pre.sh` (mounted and run with `sudo bash`) sets `/mnt/aosproof` to `root:qa` mode `1775` and `pkexec-pty-driver.py` to `0644` when those paths are not symlinks. The non-root mode scripts do not chmod the proof directory.

`qemu-img create` for the install disk has a finite timeout and fails the step before `make_proof` or QEMU starts. Every host `run_cmd` requires a finite positive timeout (`True`, `None`, NaN, and infinity are rejected). `LocalRepoServer.stop` bounds both the shutdown wait and the serve-thread join. QEMU's own QMP accept loop and `VM.stop` waits stay bounded.

Before each VM boot, the host formats the AOSPROOF ext4 image and uses `debugfs` to put the TLS setup, Update all scripts (`updateall-*.sh`), both PREP variants, PREP removal, both mode scripts, and collection script on it. The TLS script includes the public TEST CA. VT2 receives only the login, authentication, mount, and short script invocation commands; the guest mounts by label with synchronous writes. TLS setup produces `TLS.txt` on the proof disk. Each script writes a `*.started` marker. The `EXIT` trap runs `sync` and `sync -f` on the proof mount, writes the `*.done` marker, then syncs again. The host polls that marker with read-only `debugfs` and does not `cat` evidence until the marker is present. A missing file, or a transient bitmap-checksum mismatch while the guest still has the image mounted, is not ready and the poll continues until the step timeout. A regular file larger than 4 MiB fails immediately. After the VM is off, one read-only `debugfs -c` fallback is allowed if the image is still inconsistent, and that fallback is logged. The existing structured evidence is checked separately. The explicit PREP reboot, PREP poweroff, and post-update manual reboot are sent by the driver after successful checks; `fresh_boot`, `update_all`, and post-reboot checks use QMP `system_powerdown` on the host side.

The driver captures numbered `screen-<tag>-<n>.png` images after login and script invocation, at five-minute intervals during script waits, and on timeouts or detected failures while the VM is available. A missing STARTED marker fails with `guest script never started` after at most 300 seconds. A missing completion marker, malformed marker, or nonzero script exit also fails the step. Inspect the corresponding serial log and latest screen to distinguish login, mount, authentication, and script failures. A VM that exits before a screenshot can be captured may have no final screenshot.

## Output Artifacts (`--out`)

- `tls/ca.pem`: Public TEST CA certificate used by the proof VM.
- `RESULT.json`: Overall `PASS`/`FAIL` and per-step `PASS`/`FAIL`/`SKIP` status with full check lists. `password_scan` is recorded after the proof steps. Overall `PASS` requires every proof step `PASS` and a clean scan. A failed proof step stays `FAIL` when the scan is clean. Evidence, verdicts, `RESULT.json`, and `SHA256SUMS` are created mode `0600`. Step errors are scrubbed before they are written.
- `SHA256SUMS`: SHA-256 digests of saved evidence, screenshots, logs, and `RESULT.json` (excludes `.qcow2`, `.fd`, `.sock`, `.img`, `.pw`, paths that contain the run password, and `SHA256SUMS` itself).
- `evidence-fresh.txt`, `evidence-update-all.txt`, `evidence-prep-*.txt`, `evidence-autoupdate-{security,all}.txt`, `evidence-post-{security,all}.txt`: Structured guest output plus per-check `PASS`/`FAIL` summary.
- Optional 0.4.5-b evidence & JSON verdicts (when selected): `evidence-upgraded-040-upgrade.txt`, `evidence-upgraded-040.txt`, `verdict-upgraded-040.json`, `upgraded-040-{polkit-list,updates-before,polkit-plan,review,confirm,updates-during,result,updates-after}.png`, `evidence-stock-units.txt`, `verdict-stock-units.json`, `pkexec-prompt-stock-{off,security,all}.png`, `final-stock-units.png`, `evidence-avalonos-repo.txt`, `verdict-avalonos-repo.json`, `pkexec-prompt-avalonos-repo.png`, `final-avalonos-repo.png`.
- `greeter-fresh.png`, `greeter-post-security.png`, `greeter-post-all.png`: VT1 greeter screenshots.
- `pkexec-prompt-update-all.png`, `pkexec-prompt-security.png`, `pkexec-prompt-all.png`: VT2 screenshots of the polkit `pkttyagent` admin authentication prompt prior to password entry.
- `final-update-all.png`: VT2 screenshot showing the final state after Update all completed without rebooting.
- `screen-<tag>-<n>.png`: Numbered VT diagnostics during script steps.
- `serial-*.log`, `qemu-*.out`: Serial and QEMU diagnostic logs per boot stage.
- `*.qcow2`: Deleted automatically at the end of the run unless `--keep-disks` is passed.

At the end of the run the driver stops the repo server, fills skipped steps, shreds remaining `proof*.img` and `*.pw` files under `--out` plus the private seed, then scans every regular file under `--out` for the password as UTF-8, UTF-16-LE, UTF-16-BE, and base64 (standard and urlsafe, three alignments). Symlinks and walk errors fail closed. Closed `qmp-*.sock` sockets are removed before the scan. `RESULT.json` is written after the scan. `python3 run-autoupdate-proof.py --scan-only DIR` repeats that scan: the password is one stdin line (a trailing newline, and a preceding CR, are stripped) and is not echoed. A hit prints only the relative path, or `redacted` when the path itself contains the password.

Before entering credentials, VT2 login checks a temporary host-side PPM screendump for a mostly near-black text console. It retries the switch up to six times if needed and fails the step without entering credentials if the console is not confirmed. Likewise, before typing anything into the first-boot TUI on VT1, the driver polls temporary host-side PPM screendumps for the time-zone page (up to 60 attempts x 5 s when `tz=True`), presses Enter, and then polls for the user-creation page (up to 24 attempts x 5 s) before typing the username and passwords. Each predicate checks exact palette shares (background, forest green, and absence of greeter magenta) so an initrd boot console, VT2 text shell, or post-firstboot greeter never receives credentials. If either page is never confirmed, the driver raises `first-boot TUI not reached` before typing any password, failing the step closed while cleanup still runs. Temporary screendumps are kept in a private directory and removed after each check; guest scripts and credentials are not retried.
