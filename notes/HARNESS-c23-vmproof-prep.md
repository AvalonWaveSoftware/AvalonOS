# c23 VM proof preparation

The prior Fedora run passed installation and first boot, then timed out on PREP boot A without PREP_A evidence or a marker. Serial shows a login prompt but does not show VT2. A lost login, sudo prompt, or the long typed TLS heredoc/script leaving the shell in the wrong state are plausible; there is not enough evidence to identify the cause. No PREP screenshots were captured.

The host now populates each fresh AOSPROOF ext4 image with TLS (including the public test CA), collection, PREP, and both mode scripts before VM start using mke2fs/debugfs. VT2 uses short commands and mounts the label with synchronous writes. Scripts emit STARTED and EXIT markers; existing evidence sections remain the basis for checks. The driver waits at most 300 seconds for STARTED, checks completion rc, and records numbered screenshots after login and invocation, every five minutes, and on failures where QEMU is still available. PREP reboots/poweroff and the post-update manual reboot are explicit driver actions after evidence checks. No reboot is added to automatic service execution. TLS still alters the disposable guest's trust anchor and hosts file, as required by the proof.

## CERT self-check

| Rule | Where | Result |
| --- | --- | --- |
| ENV03-C | host fixed tools/clean env; generated guest scripts | Pass: fixed PATH and locale; no host shell invocation |
| ERR33-C | debugfs/mke2fs calls, marker polling, evidence parsers | Pass for changed control paths: subprocess status and marker values checked; guest operation results required by proof are checked in evidence |
| STR02-C / INT30-C | proof names, script names, CA format, markers, debugfs stat and evidence reads | Pass with limitation: reads first check on-disk size; a concurrently changing guest file is not an atomic snapshot |
| FIO45-C | mounted proof label and host temporary script directory | Pass for proof artifacts; test TLS intentionally writes the guest trust anchor and hosts file, and existing pkexec output remains in guest /tmp |
| MSC41-C | VT2 password handling, TLS temporary keys | Existing `line_secret` and private temporary key handling retained; no passwords in generated scripts |
| ERR / cleanup | VM stop, evidence and result paths | Screenshots are best effort when QEMU is alive; an abrupt VM exit or storage failure can prevent a final screenshot or marker |

## SP 800-193

No product or boot-integrity code was changed. Mode evidence still checks baseline verification, unchanged boot ID and boot list, needs-restarting, and reboot-pending status; the subsequent explicit manual reboot is checked at the greeter. This is a harness change and does not establish a new VM proof result.

## Verification and gaps

- `PYTHONPYCACHEPREFIX=/tmp/c23-pycache python3 -m py_compile testing/vm/run-autoupdate-proof.py`.
- `PYTHONPYCACHEPREFIX=/tmp/c23-pycache python3 -m unittest discover -s testing/vm -p test_autoupdate_proof.py -v`: four offline tests pass; covers shell syntax, EXIT failure markers, start timeout, invalid markers, and parser checks.
- Fedora/KVM and the kit are unavailable in this Mac workspace; no end-to-end VM run, debugfs delivery integration, or screenshot validation was performed. Re-run on the original Fedora host and inspect the new screens and evidence.
