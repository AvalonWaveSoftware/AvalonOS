# f3b recheck fixes

The actions plugin scan now reports a missing `actions.conf` as WARN. The scanner's existing WARN exit code is 1, which the software center scan gate accepts; FAIL remains exit 2. A present disabled, malformed, unreadable, non-regular, oversized, invalid UTF-8, or symlinked file remains FAIL. The file is opened without following links and nonblocking so a special file cannot stall the scan. The AvalonOS `repo_gpgcheck` and global `plugins` checks are unchanged. This supersedes the missing-file behavior described in the earlier f3 harness note.

The test-key record check now distinguishes awk match (0), no match (1), and errors or signals (other statuses), failing closed on errors. The new offline test uses only synthetic armor and mocked command output; it exercises match, no match, error, and signal. No real key material is used in this test.

Verification: `bash testing/offline/key-record-status-test.sh`, shell syntax checks, and `git diff --check` passed. Rust tests could not be run here: `cargo` is not installed. The scanner tests cover absent, disabled, enabled, malformed, dangling symlink, oversized, invalid UTF-8, and non-regular file cases. The existing scan gate test checks that WARN is accepted and FAIL rejected.

CERT self-check: ERR33-C checks command and file errors; IDS01/IDS03 and STR bound and validate external configuration without echoing its contents; FIO21-C closes file handles through Rust ownership and rejects unsafe file types; ENV03-C the test confines command shims to a temporary PATH; MSC41-C propagates unexpected awk statuses. No secrets, keys, or passwords were used. SP 800-193 Detect: missing optional configuration is reported as WARN, while disabled or invalid configuration is detected and fails closed.
