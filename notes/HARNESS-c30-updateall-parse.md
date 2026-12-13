# c30 Update all transaction parsing

DNF 5.4 emits a `replacing` sub-row for each upgraded package. The Update all parser rejected the extra field, causing plan resolution to fail on real upgrades. The existing synthetic fixture omitted these rows.

The parser now validates and skips one directly adjacent replacing row after a package in an upgrade, downgrade, reinstall, or replace section. It validates row shape, package, architecture, version, repository (including @System and repository hashes), size and control characters, and recognizes removal of unused dependencies. Plan schema and drift comparison remain unchanged. `sc-apps` uses the same parser for its preview and still checks incoming install/upgrade packages for replacement of system packages. The real dnf5 5.4.9 output is included as a test fixture; tests cover all expected plan rows, section mappings, legal sub-rows and malformed or misplaced rows.

Parsers checked: `updateall.rs` transaction table and repoquery output; `apps.rs` transaction preview and repoquery output; `autorun.rs` (automatic output is not parsed, only command status); other Rust and script sources searched for transaction table section names and whitespace parsing. No other dnf transaction table parser was found. The scan gate, GPG policy, boot baseline and reboot behavior were not changed.

| CERT rule | Where | Result |
| --- | --- | --- |
| ERR33-C | parser and preview | Pass: malformed output returns errors; no runtime unwrap added. |
| STR02-C | transaction rows | Pass: bounded token validation, exact row lengths and sections, controls rejected. |
| INT30-C / INT32-C | parser | Pass: fixed small field offsets, existing package limit and checked source counts; size lengths bounded. |
| ENV03-C / ENV33-C | command execution | Pass: no execution changes. |
| FIO and POS rules | filesystem and privilege | Pass: no production filesystem or privilege changes. |
| MSC41-C | errors and logs | Pass: no external row data or secrets added to logs. |

Validation: `git diff --check` passed. Rust tests and rpmlint could not be run on this Mac: the common rules explicitly prohibit cargo and podman; rpmlint availability is not assumed. Run the sc-helper tests and RPM/rpmlint checks in the Linux build environment. No commits made.
