# c17 release repository URL gate reverse test

Added `testing/offline/release-repo-url-gate-reverse.sh` and registered it in `testing/offline/run-gates.sh` immediately after `release-repo-url-gate.sh`. The new line is a normal `run_gate` call with no extra arguments. Exit 77 is a skip, which `run_gate` already records. `--release` still treats that skip as fatal, same as the other gates.

The default mode builds synthetic noarch RPMs with `rpmbuild -bb --define "_topdir $tmp/top"` inside `mktemp -d` and removes that directory on exit. Nothing is fetched. Two sets:

- Release: `avalonos` ships `/etc/yum.repos.d/avalonos.repo` with `baseurl=https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/`, `gpgcheck=1`, `repo_gpgcheck=1`, `sslverify=1`. `avalonos-integrity` ships `/usr/share/avalonos/dnf-policy.v1` containing `avalonos.priority=99` and no URL.
- TEST: the same two packages, with `baseurl=http://10.0.2.2:18080/repo/$releasever/$basearch/`.

Assertions: release set in release mode exits 0; TEST set with `--test-build` exits 0; TEST set in release mode exits 1 and the gate output contains `FAIL`; release set with `--test-build` exits 1. A release set plus `avalonos-extra`, whose payload file contains `10.0.2.2`, fails in release mode. A release set whose repo file has `gpgcheck=0` fails in release mode. A gate exit other than 0 or 1 (usage, skip, or a missing tool) fails the test instead of counting as a content rejection.

`--real RELEASE_REPO TEST_REPO` runs only the four acceptance assertions against those directories. Paths that are empty, start with `-`, or contain a newline are rejected (exit 2).

The c14 gate script is mode 0644, so this test runs it with `/usr/bin/bash`. That mode was left unchanged.

## How to run

```bash
testing/offline/release-repo-url-gate-reverse.sh
testing/offline/release-repo-url-gate-reverse.sh --real RELEASE_REPO TEST_REPO
```

`testing/offline/run-gates.sh --repo DIR` runs the default (synthetic) mode. If `rpmbuild` is not on `PATH=/usr/sbin:/usr/bin`, the script prints `SKIP: rpmbuild missing` and exits 77.

## Results

Host has `/usr/bin/rpmbuild` (RPM 6.0.2). `bash -n` passed. Default run, stdout, exit 0, stderr empty:

```text
ok   release set in release mode
ok   TEST set with --test-build
ok   TEST set in release mode (rc=1)
ok   release set with --test-build (rc=1)
ok   release set with 10.0.2.2 in another RPM (rc=1)
ok   release set with gpgcheck=0 (rc=1)
ok   release-repo-url-gate-reverse
```

`rpmbuild` warns that the fixture spec has no changelog. The build still exits 0 and the packaged paths match the spec.

Also checked here, not part of the default transcript:

- Bad arguments, a missing directory, a leading-dash path, and a directory name containing a newline: exit 2.
- `--real` on two empty directories: exit 1. The gate's exit 77 is reported as an unexpected gate status, not as a passing rejection.
- `--real` on two rpmbuild trees with the same payload shapes as the synthetic sets: exit 0, the four `ok` lines above (without the leak and `gpgcheck=0` lines).
- `--real` with those directories swapped: exit 1.
- With `/usr/bin/rpmbuild` hidden by an overlay mount: stdout `SKIP: rpmbuild missing`, exit 77.

| CERT rule | Where | Self-check |
| --- | --- | --- |
| ENV03-C | Script prologue and tool invocation | Pass: `PATH=/usr/sbin:/usr/bin`, `LC_ALL=C`. `rpmbuild` must be `/usr/bin/rpmbuild` or `/usr/sbin/rpmbuild`. The gate is run as `/usr/bin/bash` plus the fixed script path. No `eval`. |
| ERR33-C | `rpmbuild`, file setup, and every gate call | Pass: expected nonzero statuses are captured with `rc=$?`. Exit 2 and 77 are not treated as content failures. `set -euo pipefail` remains on. |
| STR02-C | Fixture names, payload paths, URLs, and `--real` arguments | Pass: package names, payload paths, the two baseurls, and `gpgcheck` are allowlisted before use. `--real` directories must exist, must not look like options, and must not contain a newline. Caller paths are not printed. |
| FIO21-C / FIO45-C | Synthetic build tree | Pass: `mktemp -d`, files created inside it, `trap` removes it and keeps the script's exit status. |
| MSC41-C | Fixtures and logs | Pass: no secrets, keys, or passwords. |
| INT30-C | RPM counts | Pass: the count stops and fails if it passes the expected small bound. |

SP 800-193: no impact. This job only adds a test and one `run-gates.sh` entry. No boot, kernel, GRUB, or baseline path was changed.

Gaps: no product release or TEST RPM directory was in the tree, so the default result is the synthetic sets. `--real` was exercised on privately built trees with the same payloads, not on an ISO repository. The c14 gate file is not executable; `run-gates.sh` still invokes that file directly, which returns 126 until its mode is fixed in a job that is allowed to change it.
