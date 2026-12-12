# f2-installed notes

**Incomplete:** RPM installed-app inventory, protected-package checks, RPM documentation state and eligibility, user Flatpak inventory, direct `/etc/yum.repos.d` inventory, and the requested protected-app tests are missing. The existing dnf5daemon API only exposes updates, not installed package file lists; the helper's replacement rule is an install/update transaction preview, not an installed-app property. Extending those components and the worker was outside the files this job permits editing. Flatpak is limited to the system installation because the existing removal helper only operates on that installation. The source parser assumes INI-style dnf dump output; it needs validation against a real dnf5 system. No trusted removal plan exists in sc-apps, so the specified unavailable error is returned.

Added the library inventory module with bounded system Flatpak list parsing, source helper response parsing, explicit partial failure indicators, sanitized display fields, deterministic demo data, and parser tests. The new entry points are blocking and must be called on a worker; they are not wired into the UI. `helper_client::call` itself performs terminal transitions, uses pkexec, and has no timeout, so it is not safe to call from a worker as presently implemented and source loading must not be wired until the client provides a bounded, noninteractive read-only API. Its read-only wrappers also currently require authorization. Flatpak documentation is Unknown; the default docs setting alone cannot establish whether an individual package's documentation was installed.

CERT self-check:
- MEM: no unsafe or recursion in new code; parsed rows and display fields are capped and truncated fields carry a marker. Existing process and helper clients cap output; helper output and process output can allocate up to their existing limits. Oversized or malformed rows and entry caps report partial failure.
- ERR33-C/ERR: no runtime unwrap, expect or panic in new code; failures are surfaced by source labels. RPM is always reported failed until implemented.
- STR: display fields are sanitized; validated identifiers are restricted to ASCII. No shell or command concatenation.
- INT30/INT32: bounded iteration and saturating indexing; no computed size totals.
- CON: no shared mutable state; functions are blocking and require worker dispatch. Existing helper client's terminal interaction makes that integration unsafe until repaired.
- FIO45/FIO06/POS/ENV33-C/ENV03-C: Flatpak uses an absolute path and existing bounded, timed process runner, which clears environment and sets PATH and LC_ALL, with null stdin. The requested LANG setting differs from that runner. The existing helper client uses pkexec, has no timeout, and forwards validated display environment variables; this does not satisfy the brief's IPC requirements. No temporary files are created.
- MSC41-C: no secrets used.

Validation: `git diff --check` run; cargo is unavailable on this host, so compilation and tests were not run. Evidence files were not edited or staged.
