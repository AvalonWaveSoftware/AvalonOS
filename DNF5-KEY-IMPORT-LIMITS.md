# DNF5 key import limits

Before each authorized CLI package transaction, the helpers check configured package keys against the RPM database, then run `/usr/bin/dnf5 --assumeno --refresh --setopt=avalonos.skip_if_unavailable=0 --setopt=sslverify=1 makecache`. A failed refresh, key prompt or refusal, or metadata-download failure is reported as a refusal. The subsequent affirmative transaction uses `--setopt=metadata_expire=never`; update-all also uses its existing metadata cache-only option. Automatic updates use the same refresh and expiry setting. Documentation reinstalls refresh before each transaction. Read-only queries and previews use `--assumeno`.

The Software Center D-Bus transaction uses dnf5daemon rather than the CLI. It answers every key request with `confirm_key(false)` and reports the refusal. The package-key preflight remains in place.

DNF5 5.4.x CLI diagnostics and behavior need a Fedora VM test with separate fresh repository metadata and RPM keyrings. The refresh and transaction run in separate processes; configuration changes, cache changes, or plugins between them are not controlled by this mechanism. Diagnostic matching cannot guarantee recognition of every possible DNF message or prevent imports by plugins. Signature checks remain enabled as configured.
