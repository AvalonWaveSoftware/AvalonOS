# f1-catalog notes

**Incomplete:** RPM AppStream fallback reads only uncompressed `.xml`; compressed `.xml.gz` files are reported as unsupported, so systems shipping only compressed metadata will not get RPM catalog rows. It cannot determine which cached metadata belongs to currently enabled repositories, the RPM repository name, installed state or version; RPM entries therefore use `RPM`, `Available` and `unknown` as provisional values. This does not fully meet the requested enabled-repository inventory or accurate status. Flatpak catalog categories are unavailable from the selected CLI columns and are grouped under Other. The synchronous `load_catalog` must be invoked by a future worker; this job explicitly forbids wiring the existing worker/UI. Cargo is unavailable here, so compilation and tests have not been run.

Added the library catalog module, bounded read-only Flatpak and AppStream adapters, deterministic offline demo, partial-failure reporting, and sorted/deduplicated category grouping. Local fake sources exercise sanitization, caps, source failure isolation and grouping; an entity and demo test are also included. The AppStream parser is deliberately limited and does not handle every XML construct or localized name selection. No evidence files were modified.

CERT self-check:
- MEM: no unsafe or recursion. Source reads and returned rows/fields/categories have finite caps; field and row truncation are indicated. Directory traversal and error collection are finite, though directory/file traversal limits can omit data. Flatpak process runner rejects oversized output instead of returning truncated rows.
- ERR33-C/ERR: no runtime unwrap/expect/panic added. Source and per-installation failures are returned as sanitized failure messages while preserving other rows. RPM metadata gaps above remain.
- STR: external strings are sanitized at collection; `categories_from` sanitizes its inputs as well. The existing sanitizer strips control characters but does not remove the printable remainder of ANSI sequences, and repeated markup escaping can add backslashes. No shell or concatenated command lines are used.
- INT30/INT32: limits use saturating operations and bounded iterations.
- CON: no shared mutable state introduced. The synchronous API performs I/O and must be called from an existing worker/channel; no UI wiring was authorized in this job.
- FIO45/FIO06/POS, ENV33-C/ENV03-C: fixed absolute Flatpak executable, existing bounded process runner with timeout, cleared environment, PATH and LC_ALL=C.UTF-8, null stdin, no shell or temporary files. The brief asks for LANG; the existing runner uses LC_ALL instead. Metadata uses non-privileged reads.
- MSC41-C: no secrets handled or logged.

Verification: `git diff --check` passed. Cargo and the existing tests could not be run on this host. The status table in `evid/CODEX-e1-wire-app.md` was reviewed; tab integration remains outside this job.
