# n1 rescue documentation notes

- Corrected the rebaseline command in both install guides and the packaging
  README; expanded the recovery guide and documented the shipped units,
  first-boot baseline, login gate, transaction hooks and AIDE integration.
- Distinguished the effective-root `rebaseline` argument, which checks RPM
  packages, needs an existing baseline, displays differences and asks for
  `REBASELINE`, from interactive tty1 recovery, which asks for root/wheel PAM
  credentials after review. The command-line path does not invoke PAM.
- Described Protect, Detect and Recover without claiming rebaseline restores
  files; included manual boot-file writers and the untested ISO chroot route.
- Read `recovery.rs`, `baseline.rs`, `verify.rs`, the binary entry points,
  integrity unit and PAM files, RPM specs, AIDE cron and initialization unit.
  Command path and verb are supported by the RPM installation and entry point.
- Validation: `git diff --check` passed. A temporary Python assertion check
  covered all four documents for the correct command, old-command removal,
  authentication distinction, prerequisites, four writers and QA caveat; it
  passed and would fail on the original documents. Searched root/docs Markdown
  and text for the rejected command; only immutable evidence contains it.

## CERT self-check

- MEM: Documentation-only change; no memory management modified.
- ERR33-C: No runtime error handling changed; documentation states RPM and
  baseline prerequisites and does not claim the recovery route was tested.
- STR02-C: Commands are literal, with no user-supplied shell interpolation;
  no runtime string validation changed.
- INT30-C / INT32-C: No arithmetic or bounds handling changed.
- ENV33-C / ENV03-C: No process launching or environment handling changed;
  the documented commands use no shell metacharacter tricks.
- POS / CON: No process, concurrency, locking or signaling code changed.
- FIO21-C / FIO06-C / FIO45-C / FIO01-C: No file I/O implementation changed.
- MSC41-C: No credentials, passwords or keys are included in the docs.

## Gaps

- ISO rescue mounting and chroot rebaseline have not been tested end to end;
  QA must perform the requested target ISO test. Mount layout is installation
  dependent, so no guessed device-specific commands are supplied.
- The brief also asks for unit tests but explicitly restricts this job to the
  named documentation files and says no code tests. No unit test files or Rust
  code were changed; the temporary documentation assertions above are not a
  committed regression test.
