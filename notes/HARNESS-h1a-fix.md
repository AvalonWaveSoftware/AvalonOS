# QA-045-H1 fail-safe update state

RPM refresh, query, post-commit reload, worker panic and disconnection now invalidate the displayed update state. The Updates summary keeps a sanitized failure explanation until a successful query, and Full confirmation cannot claim zero or start a preview while the state is unknown. Restart-check failures are shown as unknown, including in the notification helper.

The daemon rejects malformed or unmatched update rows and fails when metadata expiration fails. The sole exception is the exact trimmed daemon message `Cache directory does not exist`; all other failure messages, including empty messages, fail closed. A successful empty query remains distinct. No permissions or umask settings were changed. This does not establish whether a daemon's successful repository load is complete or diagnose the original VM issue.

Validation: notification action shell tests passed; notification helper Python syntax and `git diff --check` passed. Cargo is unavailable on this host, so the added Rust tests and compilation require the Linux build box. VM verification against real daemon responses and hardened permissions remains necessary.
