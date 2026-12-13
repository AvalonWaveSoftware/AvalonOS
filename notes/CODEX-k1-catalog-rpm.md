# k1-catalog-rpm notes

The existing shared process runner sets `LC_ALL=C.UTF-8`, not the requested `LANG=C.UTF-8`. The brief restricts product edits to catalog.rs, and the runner clears the environment itself, so this job cannot change that behavior. Cargo and rustc are unavailable; compilation and tests could not be run here.

RPM acquisition now reads `.xml.gz` using the bounded process runner and `/usr/bin/gzip -dc --`, obtains the origin and release version from AppStream, and queries RPM once for installed package versions. A failed or incomplete RPM inventory is reported as `RPM (installed state)` and unmatched entries show unknown status; metadata and other sources remain available. A missing origin falls back to Fedora. Fake-runner tests cover compressed metadata, installed and available versions, failed inventory, gzip failure, fallback fields and source isolation. Existing AppStream parsing remains intentionally limited and does not determine whether metadata belongs to an enabled repository. The tab wiring gaps described in evid/CODEX-e1-wire-app.md remain outside this job.

CERT self-check:
- MEM: No unsafe or recursion added. The shared runner caps each output at 8 MiB; metadata file reads, directory traversal, package records, fields, categories and catalog rows are bounded. Oversized process output is rejected; field and catalog truncation are visibly indicated, and incomplete RPM inventory is reported. Directory traversal and warnings remain bounded by fixed traversal limits.
- ERR33-C/ERR: Runtime errors are handled and source failures are reported after sanitization. A failed RPM query does not discard AppStream or Flatpak rows. No runtime unwrap/expect/panic added.
- STR: Collection sanitizes all external fields and warnings before views; commands use argument APIs, never shell concatenation. The existing sanitizer can escape markup repeatedly and preserves printable remnants of control sequences.
- INT30/INT32: Fixed bounds and saturating arithmetic govern counts and file reads; no unchecked size arithmetic added.
- CON: No shared mutable state added. Catalog I/O remains synchronous and is called from the existing loader worker/channel; the runner manages its child and reader threads. Demo loading is offline.
- FIO45/FIO06/POS, ENV33-C/ENV03-C: Absolute executable paths, no shell or temporary files; the existing runner clears the environment, sets PATH and LC_ALL, uses null stdin, caps output and applies a timeout. The LANG discrepancy is noted above.
- MSC41-C: No secrets handled or logged.

Verification: `git diff --check` passed. Tests require a Rust toolchain unavailable on this host. Evidence files were not edited.
