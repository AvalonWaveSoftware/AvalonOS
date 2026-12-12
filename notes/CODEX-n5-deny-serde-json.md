# P-L49: serde_json and yanked serde exceptions

2026-12-12: Added advisory ignores for RUSTSEC-2026-0649, -0650 and -0659 in rust/deny.toml. Fedora 44 currently supplies serde_json 1.0.154; the fixes require >= 1.0.157. The workspace manifests do not enable raw_value, but dependency-enabled features have not been verified; the review reports no HashMap<bool, ...> use and that root helpers parse JSON after polkit auth_admin. These are risk-reduction observations, not proof that the vulnerable code is unreachable. Architect must review by 2027-01-11 (30 days), or when Fedora ships serde_json >= 1.0.157, and drop the ignores when updated.

The lockfile also contains serde, serde_core and serde_derive at 1.0.229. Added crate-specific exceptions for those yanked versions, retaining yanked = "deny". Architect must review by 2027-01-11 or when non-yanked Fedora packages are available and remove the exceptions when the versions are replaced. Offline directory registries cannot check yanks.

Validation: grep confirmed all four locked versions. Four temporary Python unittest checks passed for the six unique entries, their dates and rationale, lockfile versions, unchanged licenses/bans/sources, and rejection of the original configuration. These checks are not retained in the repository because the brief limits edits to deny.toml and this note and the existing gate does not need a format change. Read the inline tables and surrounding TOML syntax carefully; a TOML parser and cargo-deny were unavailable here, so the actual cargo-deny gate remains to be run in its Fedora offline environment. The advisory snapshot was not refreshed as instructed. git diff --check passed.

Gaps: the existing snapshot predates these advisories and cannot demonstrate their detection; refresh it when permitted and run the gate with the updated database. Dependency feature unification and Fedora package availability were not independently verified. Existing unrelated exceptions have reasons and review triggers but some lack a calendar review date; they were not changed under the brief's file scope and targeted task. The requested persistent unit tests cannot be added without editing an additional file or changing the existing gate when no format change is needed; temporary tests provide change-sensitive verification only.

CERT self-check (configuration-only change):
- MEM: no memory-handling code changed.
- ERR33-C / ERR: no runtime result handling changed; syntax reviewed and focused checks passed; full TOML/cargo-deny validation remains outstanding as above.
- STR02-C: no external input handling changed; exception identifiers and reasons are fixed literals.
- INT30-C / INT32-C: no arithmetic or size handling changed.
- ENV33-C / ENV03-C: no command execution or environment handling changed.
- POS / CON: no process, concurrency, or synchronization code changed.
- FIO21-C / FIO06-C / FIO45-C / FIO01-C: no application file I/O code changed.
- MSC41-C: no secrets, passwords, logs, argv, or environment values introduced.
- SP 800-218 PW.4 / RV.1: new exceptions document rationale and dated review; pre-existing date gap is noted above.
- SP 800-193 Protect / Detect / Recover: no platform firmware or integrity mechanism changed; advisory exceptions are temporary risk acceptance, not a replacement for patching and refreshed detection.
