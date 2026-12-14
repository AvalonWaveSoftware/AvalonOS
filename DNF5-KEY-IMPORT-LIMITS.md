# DNF5 key import limits

Before each authorized CLI package transaction, the helpers inspect keys and refresh metadata with `--assumeno --refresh`, using the transaction's repository-selection and setopt arguments. Each documentation reinstall uses its recorded origin. A failed refresh or recognized failure diagnostic refuses the transaction. Transactions use `--setopt=cacheonly=metadata` and `--setopt=metadata_expire=never`; cached metadata is required while package downloads remain available. Automatic updates use the same approach. Read-only queries and previews use `--assumeno`.

The package-key preflight checks primary fingerprints, which does not establish the signing-subkey short-ID predicate DNF uses before importing a package key. A `-y` package transaction may therefore still accept such an import. See `notes/HARNESS-h1m-fix.md` for the precise gap.

The Software Center D-Bus transaction uses dnf5daemon rather than the CLI. It answers every key request with `confirm_key(false)` and reports the refusal. The package-key preflight remains in place.

DNF5 5.4.x CLI diagnostics and behavior need a Fedora VM test with separate fresh repository metadata and RPM keyrings. The refresh and transaction run in separate processes; configuration changes, cache changes, or plugins between them are not controlled by this mechanism. Diagnostic matching cannot guarantee recognition of every possible DNF message or prevent imports by plugins. Signature checks remain enabled as configured.
