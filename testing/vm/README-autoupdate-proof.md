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
  seed/seed.img
  seed/pw.txt
  # Required only when --upgraded-040 is passed:
  iso/v040/AvalonOS-netinst-x86_64-TEST.iso
  boot/v040/vmlinuz
  boot/v040/initrd.img
  boot/v040/cmdline.txt
```

`seed/pw.txt` holds a throwaway password for the test VM user `qa` (`wheel`). The password is read directly on the host, validated against the QMP US keymap, and sent via QMP keystrokes at echo-disabled prompts (`firstboot_tui`, VT2 `login`, `mode_*` `pkexec`, and `sudo -v`). For the `update_all` step, the host never types the password for `pkexec`: instead, it writes per-call `0600` `qa`-owned password files onto the unmounted proof image right before the step, the guest PTY driver deletes each file immediately after reading it (and the host removes any remaining ones in `finally:`), and the driver redacts the password from all PTY output and saved transcripts. The password is never placed in process `argv`, environment variables, guest scripts, screenshots, or logs.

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
| `--kit DIR` | Script directory | Path to the VM proof kit (`iso/f`, `boot/f`, `seed/`). |
| `--repo-dir DIR` | Auto-detected in `--kit` | Local HTTPS repository served on `127.0.0.1:18443`. |
| `--out DIR` | `<kit>/out-autoupdate-<timestamp>` | Output directory for evidence, screenshots, `RESULT.json`, and `SHA256SUMS`. |
| `--install-timeout SEC` | `3600` | Timeout in seconds for the fresh UEFI installation (1–86400). |
| `--keep-disks` | off | Retain `*.qcow2` disk images after the run (deleted by default). |
| `--upgraded-040` | off | Optional separate VM scenario: install 0.4.0 TEST ISO (`iso/v040`, `boot/v040`), enable 0.4.5-b test repo (`gpgcheck=1`, `repo_gpgcheck=1`), CLI-upgrade `avalonos*`, reboot, verify Software Center Updates count == root `dnf5 check-update` count, drive UI Update all (`U` + confirm + polkit), and assert `/usr/lib/sysimage/libdnf5` dir `0755` / direct files `0644` owned `root`. |
| `--stock-units` | off | Optional main-VM step: verify AvalonOS drop-ins refuse `dnf5-automatic.service` / `dnf-automatic.service` in mode `off` (reason in journal, no transaction) and route them through `/usr/libexec/avalonos/autoupdate-run --stock-unit` in modes `security` and `all` with status/history recorded. |
| `--autoupdate-avalonos-repo` | off | Optional throwaway-disk check: mode `all` picks up a bumped test package from repo `avalonos` with `AVALONOS_AUTOUPDATE_OK` in the journal, and an unreachable `avalonos` repo variant produces `AVALONOS_AUTOUPDATE_FAIL` naming `avalonos`. |
| `--avalonos-bump-repo-dir DIR` | `<kit>/repo-avalonos-bump` or `--repo-dir` | Optional separate local HTTPS vmrepo directory served during `--autoupdate-avalonos-repo`. |
| `--avalonos-test-pkg PKG` | Auto-detected | Optional package name expected to upgrade from repo `avalonos` during `--autoupdate-avalonos-repo`. |

Optional validated environment overrides: `VM_MEM` (MiB, default `4096`, range `1024..65536`), `VM_BOOT_WAIT` (seconds, default `150`, range `10..900`).

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | All proof steps passed. |
| `1` | One or more proof steps failed (see `RESULT.json` and `evidence-*.txt`). |
| `2` | Missing host tool, OVMF firmware, `/dev/kvm` access, required kit/repo file, or invalid arguments. |

## Proof Flow

1. **`fresh_install` + `fresh_boot`**: Installs the TEST ISO (`iso/f`) onto a fresh 40 GiB UEFI disk (`autoupdate-uefi.qcow2`), drives first-boot TUI on VT1 (`qa` + GRUB password; root remains locked), collects base evidence (`evidence-fresh.txt`), and captures `greeter-fresh.png`.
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

- **`--autoupdate-avalonos-repo` (`autoupdate_avalonos_repo`)**: Runs on a throwaway copy of the fresh-booted disk (`avalonos-repo-fresh.qcow2`, deleted in `finally`). Serves `--avalonos-bump-repo-dir` (or `<kit>/repo-avalonos-bump` / `--repo-dir`) over the local HTTPS vmrepo, verifies `[avalonos]` keeps `gpgcheck=1`/`repo_gpgcheck=1`/`sslverify=1`, prepares a bumped test package in repo `avalonos`, switches mode to `all` via `pkexec-pty-driver.py`, runs `avalonos-autoupdate.service`, and asserts the upgraded installed version plus `AVALONOS_AUTOUPDATE_OK` in the journal and ok status/history. It then cleans DNF metadata, sets the local HTTPS repository unreachable on the host without altering guest repo configuration, runs `avalonos-autoupdate.service` again, and asserts nonzero exit, `AVALONOS_AUTOUPDATE_FAIL` naming `avalonos` in the journal, and failed status/history.
- **`--stock-units` (`stock_units`)**: Runs on the main VM after `post_reboot_all`. Verifies `systemctl cat dnf5-automatic.service` and `dnf-automatic.service` load `/usr/libexec/avalonos/autoupdate-run --stock-unit`. Switches mode to `off` via polkit, starts both stock units, and asserts nonzero exit, refusal reason (`reason=stock-unit`, `mode=off`) in the journal, no DNF transaction, and refused status/history. Then switches to `security` and `all` via polkit, runs the stock units, and asserts `rc=0`, AvalonOS runner journal lines, and status/history entries.
- **`--upgraded-040` (`upgraded_040`)**: Boots a separate UEFI VM (`upgraded-040-uefi.qcow2`) from `<kit>/iso/v040/AvalonOS-netinst-x86_64-TEST.iso` and `<kit>/boot/v040/*`, drives first-boot TUI, connects to the kit's 0.4.5-b test repo (`gpgcheck=1`, `repo_gpgcheck=1`, test key), upgrades `avalonos*` packages to `0.4.5` via the CLI, and reboots. After reboot, verifies root and non-root `dnf5 check-update` parity, launches `/usr/bin/avalonos-software-center` headless on VT2 through `sc-ui-pty-driver.py`, asserts the Software Center Updates tab count matches root `dnf5 check-update`, drives Update all through the UI (`U` -> Review -> `Tab` -> `Enter` confirm, handling both polkit prompts from `0600` per-call password files deleted on read), captures QEMU screendumps (`upgraded-040-updates-before.png`, `upgraded-040-polkit-plan.png`, `upgraded-040-review.png`, `upgraded-040-confirm.png`, `upgraded-040-updates-during.png`, `upgraded-040-result.png`, `upgraded-040-updates-after.png`), asserts UI success + `history.jsonl` `update-all` `result: ok`, and verifies `/usr/lib/sysimage/libdnf5` is `0755` owned `root:root` and every direct file under it is `0644` owned `root:root`.

## Script delivery and diagnostics

Before each VM boot, the host formats the AOSPROOF ext4 image and uses `debugfs` to put the TLS setup, Update all scripts (`updateall-*.sh`), both PREP variants, PREP removal, both mode scripts, and collection script on it. The TLS script includes the public TEST CA. VT2 receives only the login, authentication, mount, and short script invocation commands; the guest mounts by label with synchronous writes. TLS setup produces `TLS.txt` on the proof disk. Each script writes a `*.started` marker. The `EXIT` trap runs `sync` and `sync -f` on the proof mount, writes the `*.done` marker, then syncs again. The host polls that marker with read-only `debugfs` and does not `cat` evidence until the marker is present. A missing file, or a transient bitmap-checksum mismatch while the guest still has the image mounted, is not ready and the poll continues until the step timeout. A regular file larger than 4 MiB fails immediately. After the VM is off, one read-only `debugfs -c` fallback is allowed if the image is still inconsistent, and that fallback is logged. The existing structured evidence is checked separately. The explicit PREP reboot, PREP poweroff, and post-update manual reboot are sent by the driver after successful checks; `fresh_boot`, `update_all`, and post-reboot checks use QMP `system_powerdown` on the host side.

The driver captures numbered `screen-<tag>-<n>.png` images after login and script invocation, at five-minute intervals during script waits, and on timeouts or detected failures while the VM is available. A missing STARTED marker fails with `guest script never started` after at most 300 seconds. A missing completion marker, malformed marker, or nonzero script exit also fails the step. Inspect the corresponding serial log and latest screen to distinguish login, mount, authentication, and script failures. A VM that exits before a screenshot can be captured may have no final screenshot.

## Output Artifacts (`--out`)

- `tls/ca.pem`: Public TEST CA certificate used by the proof VM.
- `RESULT.json`: Overall `PASS`/`FAIL` and per-step `PASS`/`FAIL`/`SKIP` status with full check lists.
- `SHA256SUMS`: SHA-256 digests of all saved evidence, screenshots, logs, and `RESULT.json` (excludes `.qcow2`, `.fd`, `.sock`, `.img`, and `SHA256SUMS` itself).
- `evidence-fresh.txt`, `evidence-update-all.txt`, `evidence-prep-*.txt`, `evidence-autoupdate-{security,all}.txt`, `evidence-post-{security,all}.txt`: Structured guest output plus per-check `PASS`/`FAIL` summary.
- Optional 0.4.5-b evidence & JSON verdicts (when selected): `evidence-upgraded-040-upgrade.txt`, `evidence-upgraded-040.txt`, `verdict-upgraded-040.json`, `upgraded-040-{updates-before,polkit-plan,review,confirm,updates-during,result,updates-after}.png`, `evidence-stock-units.txt`, `verdict-stock-units.json`, `pkexec-prompt-stock-{off,security,all}.png`, `final-stock-units.png`, `evidence-avalonos-repo.txt`, `verdict-avalonos-repo.json`, `pkexec-prompt-avalonos-repo.png`, `final-avalonos-repo.png`.
- `greeter-fresh.png`, `greeter-post-security.png`, `greeter-post-all.png`: VT1 greeter screenshots.
- `pkexec-prompt-update-all.png`, `pkexec-prompt-security.png`, `pkexec-prompt-all.png`: VT2 screenshots of the polkit `pkttyagent` admin authentication prompt prior to password entry.
- `final-update-all.png`: VT2 screenshot showing the final state after Update all completed without rebooting.
- `screen-<tag>-<n>.png`: Numbered VT diagnostics during script steps.
- `serial-*.log`, `qemu-*.out`: Serial and QEMU diagnostic logs per boot stage.
- `*.qcow2`: Deleted automatically at the end of the run unless `--keep-disks` is passed.
