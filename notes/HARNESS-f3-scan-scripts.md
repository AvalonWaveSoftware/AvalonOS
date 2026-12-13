# HARNESS f3-scan-scripts

Comma-joined repository URLs are rejected, the AvalonOS repo metadata signature and the libdnf5 actions plugin fail closed, and the release-URL and signing gates check the keys and paths they were missing. Changes are uncommitted.

## P-M15 — every baseurl is checked

`https()` in `rust/dnf-config-scan/src/lib.rs:83` rejects an empty token and any comma. `every_https` (`lib.rs:102`) splits on comma and whitespace and runs that check on every URL. An empty value with no comma stays allowed, which is what the Fedora and RPM Fusion fixtures use. A comma with an empty slot fails. `baseurl`, `metalink`, and `mirrorlist` all use `every_https` (`lib.rs:228`).

`valid_url` in `rust/sc-helper/src/source_add.rs:12` rejects `','` with the other configuration characters. `add()` still returns `invalid-input` before `reserve()`. There is no separate `https()` in that file; the scanner function is the one named in the finding. `software-center/src/ui/source_forms.rs` was left as it was.

Tests: `comma_joined_urls_fail_and_every_https_url_is_checked` (`lib.rs:884`) and `rejects_comma_joined_urls` (`source_add.rs:158`), both for `https://a/x,http://b/y` and `,file:///x`. An all-https list does not fail. Findings do not contain the canary host.

## P-L69 — avalonos metadata, plugins, actions, excludes

`repo_gpgcheck=0` on the id `avalonos` is FAIL (`lib.rs:234`). Every other repo, including `updates`, `fedora`, and the RPM Fusion ids, stays WARN. A missing or non-boolean value stays FAIL.

`[main] plugins` fails only when the key is present and is not `1`, `true`, `True`, `yes`, `Yes`, `on`, or `ON` (`lib.rs:213`). A missing key stays OK, so the minimal fixture still has no plugins finding.

`disable_excludes` fails when a comma- or whitespace-separated token is `all` (any case), `*`, or contains `avalonos` (`lib.rs:117`, finding at `lib.rs:218`). The finding actual is the fixed label `all or avalonos`. Empty, `fedora`, `updates`, and `main` do not fail.

`actions.conf` is checked in `scan_detailed` after `check()` (`lib.rs:445`), so the pure `check()` tests are unchanged. The path is `etc/dnf/libdnf5-plugins/actions.conf` (`lib.rs:391`). Missing, unreadable, not a regular file, a symlink (`O_NOFOLLOW`), too large, or bad UTF-8 is FAIL. In `[main]`, `enabled` set to anything other than the true set above is FAIL. A file that does not set `enabled` does not disable the plugin. The finding does not echo the file text. Scan tests that expect OK plant `enabled=1` (`plant_actions`, `lib.rs:517`).

Tests: `avalonos_repo_gpgcheck_plugins_and_disable_excludes` (`lib.rs:906`) and `actions_conf_missing_or_disabled_fails` (`lib.rs:954`).

## P-L65 — release repo allowlist

`repo_values` in `testing/offline/release-repo-url-gate.sh:21` allows only `name`, `baseurl`, `enabled`, `gpgcheck`, `repo_gpgcheck`, `gpgkey`, `sslverify`, and `skip_if_unavailable`. Any other key, including `pkg_gpgcheck`, `metalink`, `mirrorlist`, and `sslcacert`, fails. Duplicates still fail. `gpgcheck`, `repo_gpgcheck`, and `sslverify` must be `1`, and `gpgkey` must be present.

Release mode pins `gpgkey` to `file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos` (`release-repo-url-gate.sh:13`). Test mode also accepts `file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-test`, so a release-shaped repo still passes `--test-build`. `check_tree` (`release-repo-url-gate.sh:67`) fails on any other `*.repo` or any file under `repos.override.d`, and does not print that path. The self-test writes the shipped key set (`name`, `enabled`, `skip_if_unavailable`, and the pinned `gpgkey`) and then the negative cases.

## P-L66 — signing path checks on every run

`scripts/sign-rpms.sh:51-61` now resolves the repo root, `GNUPGHOME`, and the passphrase file with `realpath -e` on every run, rejects whitespace or `%` in the raw and resolved `GNUPGHOME` before `rpmsign --define`, requires both paths to be outside the repo, and requires the key home to be mode `0700`. Symlink rejection of the two paths is unchanged and still happens first. The test-key fingerprint check later in the script is unchanged, so a production fingerprint in test mode still exits 1 with `is not the key for` after the path checks pass.

`testing/offline/sign-rpms-path-test.sh` uses temp directories and a marker `AVALONOS_RPMSIGN`. The marker is not created. Cases: whitespace, `%`, mode other than `0700`, a directory inside the repo, a resolved path that introduces a space, a good layout that stops at `secret key` (no signing), and the production fingerprint in test mode. Registered from `testing/offline/run-gates.sh:49`.

## P-L67 — testseed fixture and empty repo

`release-repo-url-gate.sh:176` exits 1 when the directory has no RPMs. `release-repo-url-gate-reverse.sh` builds an `avalonos-testseed` RPM (`:305`) next to the release repo file and the policy RPM. Release mode is `failtext`. `--test-build` is zero. An empty directory is `nonzero` (`:325`), which is exit 1 rather than the old skip 77. Synthetic fixtures now include the pinned production `gpgkey`, or the new required key would fail them. `http` and `gpgcheck=0` still fail.

## P-L73 — test key must be public-only

After the armor-header check, `scripts/avalonos-keys.sh:52` rejects any `sec` or `ssb` record from `gpg --show-keys --with-colons`. The awk `END` rule sets the status, because an earlier `exit` in the main rule is overwritten by `END`. `testing/offline/test-key-input-test.sh` rewrites a throwaway secret export's armor header to a public header and expects exit 2 and `test key must be public-only`. The throwaway key is created under `mktemp` with an empty passphrase and removed with the temp directory. The packaged public keys are only read to confirm the existing pins.

## B11 — alias helper entry

The optional `AOS_RPM_DIR` block in `testing/systemd/alias-is-enabled-test.sh` no longer pipes straight into `sc-autoupdate`. The container has no polkit agent. The copied helper creates wheel user `aos-alias` if needed and runs the helper as root with `PKEXEC_UID` set (`alias-is-enabled-test.sh:58`), which is the credential `pkexec` sets after authorization. `mode` is only `security` or `off`. `testing/offline/alias-helper-entry-test.sh` runs `bash -n` and requires every uncommented `sc-autoupdate` line to contain `PKEXEC_UID=`. Registered from `run-gates.sh:50`. The Podman test was not run here.

## CERT self-check

| Rule | Where | Result |
|---|---|---|
| STR02-C | `every_https`, `valid_url`, repo allowlist, `GNUPGHOME` whitespace/`%` before `--define`, helper `mode` | Pass. Comma-joined URLs, unknown repo keys, and macro metacharacters are rejected before use. Findings use fixed labels. |
| ERR33-C | `realpath`, `find`, `gpg --show-keys`, `awk` status, RPM payload checks | Pass. Failed path resolution exits 2. A missing or disabled `actions.conf` is a FAIL finding, not a scanner abort. |
| FIO45-C / FIO21 | `realpath -e`, `O_NOFOLLOW` on `actions.conf`, `mktemp`, symlink rejection before realpath | Pass. The actions file is opened with `O_NOFOLLOW` and `O_CLOEXEC`. Tests use temp directories. |
| ENV03-C / ENV33-C | edited shell scripts | Pass. `set -euo pipefail`, quoted expansions, fixed `PATH`, no `eval`. |
| SP 800-193 Protect | release-repo-url-gate, sign-rpms path checks | Pass. Extra repo files, a wrong `gpgkey`, and a signing home inside the repo or not mode `0700` fail closed. No boot or reboot path was changed. |

`scan_gate` is unchanged: 0 and 1 proceed, 2 or higher is fatal. `gpgcheck` and `sslverify` stay FAIL. Nothing here reboots. Polkit `auth_admin` was not touched.

## Tests

`cargo` is not on `PATH`. The overlay toolchain is Fedora cargo/rustc 1.100.0, with `LD_LIBRARY_PATH` pointed at that overlay's `usr/lib64` and `CARGO_HOME` pointed at that overlay's `/usr/share/cargo/registry`. No repo config file was edited.

`cd rust && cargo test --offline` failed before any test ran (exit 101). The registry snapshot has no `unicode-normalization` 0.1.26, which `sc-helper` requires, and it also has no `tinyvec`. Pass count 0, fail count 0, resolve error 1.

`dnf-config-scan` was then tested offline from a temporary one-member workspace (copy under `/tmp`, same registry, repo sources not edited). 21 passed, 0 failed, including the three new tests and the existing F44, Cisco, and RPM Fusion cases. `sc-helper` tests, including `rejects_comma_joined_urls`, did not compile.

Shell: `bash -n` passed for every edited script and for `testing/offline/key-isolation-test.sh`. `release-repo-url-gate.sh --self-test` passed. `release-repo-url-gate-reverse.sh` passed, including testseed and the empty-repo exit 1. `test-key-input-test.sh`, `sign-rpms-path-test.sh`, and `alias-helper-entry-test.sh` passed. `key-isolation-test.sh` was not executed; it needs signed release and test repos. `cd testing/vm && python3 -m unittest -q test_autoupdate_proof` ran 47 tests, OK.

## Gaps

Stock AvalonOS does not ship `etc/dnf/libdnf5-plugins/actions.conf`. A scan of `/` now FAILs that finding (exit 2) until the file exists and does not disable the plugin. `scan_gate` treats exit 2 as fatal, so an update scan of an otherwise stock root stops. `packaging/rpm/avalonos.spec` was not changed; the item does not say to package the file. A present file with no `enabled` key passes, which matches "disables it or is missing."

`sc-helper` unit tests still need `unicode-normalization` 0.1.26 in the offline registry before `cargo test --offline` can build the workspace.
