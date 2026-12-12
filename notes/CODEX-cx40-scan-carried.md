# cx40-scan-carried work notes

## Summary

Partial implementation only. Empty normalized autotyper input now returns OK before opening keyboards. A poisoned persistent-device mutex drops the old device and clears the poison; the device guard attempts to release all supported keys on drop and destroys the device if a release fails. The launcher pane state file is opened nonblocking without truncation, checked by descriptor, and only then truncated. The autotyper static gate checks modifier code for input reads and checks the existing char-input capability declaration.

## Files

- `autotyper/src/inject.rs`
- `overlay/usr/share/AvalonOS/rofi-grouped`
- `testing/offline/autotyper-static-test.sh`
- `notes/CODEX-cx40-scan-carried.md`

## Open work

- The requested dnf-config-scan crate, policy generator, fixture suite, and integration are not implemented. Do not treat the scan as available.
- P-L38 trace environment variable remains ungated; request_pane still needs targeted tests, including FIFO and unowned file cases.
- P-L34 session scripts need bounded external calls and operand review; stale ID clearing and interval validation were already present but need full verification.
- Autotyper changes need unit tests, compilation and runtime verification, including poisoned mutex and release failure cases. The modifier gate is a textual check, not a data-flow proof.

## CERT self-check

The pane file now uses O_NOFOLLOW and checks the opened descriptor before truncation (FIO45-C); O_NONBLOCK prevents a FIFO from blocking the open. No claim of a complete CERT review is made: the unimplemented scanner and remaining carried findings have not been assessed. No credentials or secrets were introduced. Rust tests were not run because cargo is unavailable. `autotyper-static-test.sh`, Python syntax compilation, and `git diff --check` passed.
