# c34 polkit color and prompt-match fail-closed

Test harness only. No shipped product, helper, scanner, or packaging code was modified. `mode_security`, `mode_all`, `prep_*`, `fresh_install`, and `fresh_boot` behavior is unchanged.

polkit 127's textual agent colors its banners, so a real prompt looks like `\x1b[1;31m==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\x1b[0m`. The old matchers required that text at column 0, so the PTY driver never reached `ready`.

## Changes

`testing/vm/run-autoupdate-proof.py`

- `normalize_transcript_line()` strips trailing CR characters and ANSI CSI/OSC sequences with two linear patterns (`ESC [ … final` and `ESC ] … BEL` or `ST`). It is the only normalizer. `build_guest_pkexec_pty_driver()` embeds that function, plus the banner, auth-end, password, and `check_prompt` helpers, into the guest driver, so the driver and the host evidence evaluator cannot drift.
- Matching uses the normalized line. Saved transcript bytes are not rewritten. Evidence still has to show exactly one contiguous `org.avalonos.softwarecenter.update-all` action line and a `Password:` line.
- A CSI or OSC sequence inside the action id does not count as a different id. The cleaned banner must appear contiguously in the raw line. A second banner, any other action id, or an auth-end line (`COMPLETE`, `FAILED`, `CANCELED`, including colored forms) stays not-ready. `check_prompt` still requires the password prompt to be the trailing line.
- `unlink_sync` no longer ignores `OSError`. `read_and_delete_pw` propagates a password-file unlink failure, and the driver records `pw_file_error` and does not start `pkexec` or write the password. `FileNotFoundError` still means the file is already gone. On the success path, a later password unlink failure is not reported as success.
- Plan, replan, and apply guest scripts write the driver rc file and sync it before the script exits. The `EXIT` trap syncs, then writes the `.done` marker, then syncs again.

## Tests

`cd testing/vm && python3 -m unittest -q test_autoupdate_proof`

33 tests, all passed (`OK`). New cases cover a colored ready prompt (including OSC and a doubled CR), colored COMPLETE/FAILED/CANCELED, a colored wrong action id, an extra banner, CSI injected inside an action id (must not match the cleaned id), raw CSI left in the saved transcript, password unlink failure before submit, and `.done` written only after the driver rc line. Existing PTY, evidence, and script checks passed. `py_compile` and `git diff --check` were clean.

No live VM run. The required unittest module still runs its existing localhost TLS checks. No new network calls were added, and no key material or environment passwords were read.
