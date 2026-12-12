# n9-spec-requires (P-L53)

Removed the four stale Python UI dependencies from the software-center RPM and updated its description to match the Rust UI, helper authorization, signature policy and notification-only restart banner. Retained python3 and all other dependencies, Provides, Obsoletes, scriptlets and file lists.

Dependency audit: searched overlay/, packaging/, rust/ and testing/ for imports and named dependencies. The legacy overlay/usr/share/avalonos-update-center/avalonos_update_center/ still imports rich (ui.py:8, sanitize.py:43), textual (ui.py:9-13, palette.py:62), gi (dnf5daemon.py:70), and dasbus (dnf5daemon.py:144, daemons.py:33). However, packaging/rpm/avalonos.spec:427 explicitly removes that entire directory from the buildroot, and the software-center %files list does not include it. Other matching imports are in unrelated desktop tools or test code; rust/software-center/tests/support includes gi test fixtures and tests/sanitize_rich.rs uses rich for test parity. The Rust executable is supplied by avalonos-rs; its spec supplies the update-center symlink. The packaged launcher overlay/usr/bin/avalonos-update-center-launch:20 uses /usr/bin/python3 and update-center-notify has a Python shebang, so python3 remains. The only occurrences of the four dependency names in testing/ are comments describing prerequisites for legacy tests, not assertions on RPM Requires.

Reviewed rust/software-center/src/ui/app_tabs.rs, helper_client.rs and main.rs for tabs, five wrappers, pkexec and restart banner; ui/tab_sources.rs and tests/policy_reference.rs cover signature policy. No new shell commands or runtime logic were introduced by the spec change.

Validation: four temporary Python unit checks passed, including a negative control that fails on the original spec, retained dependency and description assertions, legacy buildroot removal, and unchanged text outside the software-center package. The scope restriction permits no new test file or edits to unrelated tests, so these checks were not added to the tree. testing/offline/update-center-wiring-test.sh passed 16 checks; desktop-file-validate was unavailable and skipped. git diff --check passed. rpmspec is unavailable, so an RPM parse/build was not run.

CERT self-check and gaps:
- MEM: no memory management or executable code changed; not applicable.
- ERR33-C: no new operations or error paths; not applicable.
- STR02-C: fixed plain-text description only; no external strings or shell metacharacters introduced.
- INT30-C/INT32-C: no arithmetic or sizes changed; not applicable.
- ENV33-C/ENV03-C: no process invocation or environment handling changed; not applicable.
- POS/CON: no concurrency, process state, or privilege implementation changed; description summarizes existing pkexec and polkit behavior.
- FIO21-C/FIO06-C/FIO45-C/FIO01-C: no runtime file I/O changed; RPM file list and install commands unchanged.
- MSC41-C: no secrets, credentials, logging, arguments or environment variables added.
- CM-7: removes unused runtime dependencies; legacy test/build dependencies remain where needed.
- SP 800-193 Protect/Detect/Recover: no firmware, boot integrity or recovery mechanism changed; not applicable to this metadata-only task.
