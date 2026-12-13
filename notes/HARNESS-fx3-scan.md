# HARNESS fx3-scan

Sanitized repository ids in dnf-config-scan findings, limited `--diagnose` to its label line, and pinned the four Fedora 44 RPM Fusion repos the way `fedora-cisco-openh264` is pinned. Changes are uncommitted. Only `rust/dnf-config-scan/src/*.rs` was edited.

## What changed

Unknown repository ids from a dnf dump or from repo files are no longer copied into findings. These ids pass through unchanged: `fedora`, `updates`, `updates-testing`, `fedora-cisco-openh264`, `flathub`, anything starting with `rpmfusion-`, and anything starting with `avalonos`. Every other id is `unrecognized-` plus the first 12 hex digits of SHA-256 of the id bytes. `CANARY_INJECTED_72` is `unrecognized-3c79d66e4e2f`. Configuration values are still replaced with fixed labels. Scanner-generated rows (`main`, `inventory`, `scan`, `provenance`) keep those words; a dump id that happens to be one of those four words is hashed.

`--diagnose` prints only the one JSON line `{"diagnose":{"step":...,"reason":...}}` when the scan cannot complete. It does not print findings or `SCAN_RESULT`. A completed scan prints nothing in diagnose mode. The exit code is unchanged (0 OK, 1 WARN, 2 FAIL). Normal mode still prints findings and `SCAN_RESULT`.

Enabled `rpmfusion-free`, `rpmfusion-free-updates`, `rpmfusion-nonfree`, and `rpmfusion-nonfree-updates` must match these effective values. Metalinks are the installer pins in `installer/updates/etc/anaconda.repos.d/avalonos-rpmfusion.repo` (host `mirrors.rpmfusion.org`). Key paths are the files the kickstart and `keys/PINNED-FINGERPRINTS` require on the installed system, which is also what `testing/offline/install-upgrade-gate.sh` writes before it runs the scan (`$releasever` / `$basearch` expanded by dnf5):

| id | metalink `repo=` | gpgkey filename |
|---|---|---|
| rpmfusion-free | free-fedora-44 | RPM-GPG-KEY-rpmfusion-free-fedora-44 |
| rpmfusion-free-updates | free-fedora-updates-released-44 | RPM-GPG-KEY-rpmfusion-free-fedora-44 |
| rpmfusion-nonfree | nonfree-fedora-44 | RPM-GPG-KEY-rpmfusion-nonfree-fedora-44 |
| rpmfusion-nonfree-updates | nonfree-fedora-updates-released-44 | RPM-GPG-KEY-rpmfusion-nonfree-fedora-44 |

The gpgkey path is `file:///etc/pki/rpm-gpg/<filename>`. `baseurl` must be present and empty. `mirrorlist` must be empty or absent. The installer image's `file:///etc/pki/avalonos-installer/RPM-GPG-KEY-rpmfusion-*-fedora-2020` names are the install-time key files, not the repo the installed system scans, so they are rejected. A wrong host, extra metalink query, other key filename, or other key directory fails closed and is not echoed.

## CERT self-check

| Rule | Where | Result |
|---|---|---|
| STR02-C | `reported_id` / `finding` in `lib.rs` and `inventory.rs`; `write_scan_output` | Pass. Dump and repo-file ids are allowlisted or replaced with a hash prefix before they are stored or printed. URLs, key paths, and runner errors stay fixed labels. |
| ERR33-C | `sha256_hex` (`Option`), `write_scan_output` (`Result`), `main` checks the write | Pass. No new `unwrap` / `expect` / `panic!` on runtime paths. Hash or allocation failure becomes the fixed id `unrecognized-unavailable`. |
| INT30-C | `sha256_hex` bit length `checked_mul`; message buffer `checked_add` before `try_reserve` | Pass. SHA-256 compression uses `wrapping_add` because FIPS 180-4 defines addition modulo 2^32. That is not a size calculation. |
| MSC41-C | finding fields and the diagnose line | Pass. Secrets and the canary id are not written to stdout. Diagnose output is only `step` and `reason` labels. |

## NIST SP 800-193

No boot, kernel, GRUB, or baseline files were changed. The dnf-config-scan gate is stricter for the four RPM Fusion repos (exact metalink and local key) and still fails closed on gpgcheck, sslverify, and an incomplete scan. Automatic-update and reboot behavior was not part of this job and was not touched.

## Tests

`cargo test -p dnf-config-scan` is not on the default PATH. The crate's unit tests were run offline with Fedora rustc 1.100.0 from a local container overlay, against that overlay's cargo registry. 18 tests passed, including the existing F44 and RPM Fusion cases, the canary id, diagnose stdout, and the four RPM Fusion pins.

## Gaps

`packaging/integrity/README.md` still says `--diagnose` adds a line before the normal report. The brief allows edits only under `rust/dnf-config-scan/src` and its tests, so that sentence was left as it was.

Inventory findings still include the local file path. That path is not the dump value, and the section id in the same finding is sanitized.

The RPM Fusion gpgkey check requires the single effective string above. A repo line that lists two key paths fails closed. The kickstart, the release-style gate fixture, and the existing scanner fixture all use the one `/etc/pki/rpm-gpg/` path.
