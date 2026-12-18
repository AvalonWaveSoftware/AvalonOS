# c37 proof-image read race

Test harness only. No shipped product, helper, scanner, boot-baseline, or packaging code was modified. Verdict checks are unchanged.

While a guest still had the ext4 proof image mounted read-write, host `debugfs` reported `Block bitmap checksum does not match bitmap` and `stat` produced no `Type`/`Size` line. `AUTOUPDATE.done` did not exist yet. `read_proof` treated that as `invalid or oversized proof file` and aborted the 1800 s `mode_*` wait.

## Changes

`testing/vm/run-autoupdate-proof.py`

- Polling (`wait_done`, `run_guest_pkexec`) uses `poll_proof`. A missing file, or a transiently unreadable image (`ProofImageInconsistent`: bitmap/inode checksum mismatch, filesystem not open, unclean debugfs banner, stat with no size), is not ready. The existing step deadline still fails the wait. `wait_done` sleeps `PROOF_POLL_SECONDS` (5 s) between polls. Prompt polls stay on their existing 1 s / 0.5 s sleeps, bounded by the prompt deadline.
- A regular file whose `stat` size is above `MAX_EVIDENCE_BYTES` (4 MiB), or a present non-regular inode, still raises `ValueError` immediately. `cat` is not run. debugfs reads are read-only (`-w` is never passed) and time out at 60 s.
- The guest `EXIT` trap runs `sync` and `sync -f` on the proof mount, writes the `.done` marker, then syncs again. The host does not `cat` evidence until that marker is present. Marker content is read only after a clean size-checked `stat`.
- After the VM is off, `read_proof_final` tries ordinary read-only debugfs and, only if that raises `ProofImageInconsistent`, retries once with `debugfs -c` (catastrophic mode, which forces read-only) and logs the fallback. Oversized and non-regular files still fail closed. Polling never uses `-c`.
- c33 diagnostics (r16 M3): `ausearch` is piped through `head -c 262144`, and each baseline marker file is read with `head -c 65536`. Pipeline return codes are still recorded. Those caps plus the existing line caps stay under `MAX_EVIDENCE_BYTES`. Diagnostic sections are still not verdict checks.

## Tests

`cd testing/vm && python3 -m unittest -q test_autoupdate_proof`

42 tests, all passed (`OK`). New cases: transient checksum output retries then succeeds; absent marker retries then succeeds; oversized `stat` fails immediately and does not `cat` or sleep out the timeout; a started script whose `.done` stays unreadable fails with the existing timeout; `debugfs -c` is used only by the post-poweroff fallback and is logged; the finish trap orders `sync`, `sync -f`, `.done`, `sync`, `sync -f`; ausearch and baseline output are byte-capped. A real ext4 image with a flipped block-bitmap byte raises `ProofImageInconsistent` from ordinary `debugfs`, `poll_proof` returns not ready, and `debugfs -c` reads the synced marker. Existing PTY, evidence, and script checks passed.

No live VM run. The unittest module still runs its existing localhost TLS checks. No new network calls were added, and no key material or passwords were read.

## CERT and SP 800-193

| Rule | Where | Result |
| --- | --- | --- |
| ERR | `poll_proof` handles only `ProofImageInconsistent`, logs it, and retries until the existing deadline. `TimeoutExpired` is chained into that error. Other debugfs failures, oversized files, and bad markers still fail closed. | Pass |
| FIO | Proof reads use `debugfs` without `-w`. `-c` is one logged fallback after poweroff and itself forces read-only. stderr is checked before the bytes are accepted. | Pass |
| IDS | `stat` size is parsed with a bounded pattern and compared to `MAX_EVIDENCE_BYTES` before `cat`. Diagnostic producers are capped with `head -c`. | Pass |
| STR | Filename, banner, type, size, and checksum patterns are bounded. Inconsistency matching is applied to debugfs metadata, not to file contents. | Pass |
| SP 800-193 Detect | Evidence is read after the guest has synced and written the marker. A torn live image is not accepted as success. Verdict checks are unchanged. | Pass (harness-only) |

No automatic reboot path was added.
