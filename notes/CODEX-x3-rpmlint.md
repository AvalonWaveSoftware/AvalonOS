# x3-rpmlint notes

- Marked the integrity actions and PAM files as plain `%config`, retaining their existing installation modes. Package updates can restore the packaged hardened versions, while RPM verification can detect local changes.
- Added a filter scoped to the integrity package's exact `libdnf5-plugin-actions` dependency: it is the dnf5 actions plugin package, not a shared-library soname. Existing spelling filters were left unchanged.
- CERT self-check: MSC41-C: these packaging metadata changes introduce no logging or handling of secrets. FIO06-C: the config metadata preserves verification of local file changes and allows packaged versions to be restored on update; existing file installation modes remain unchanged.
- Gap: rpmlint and RPM build tools are unavailable in this environment, and no RPM artifacts are present, so the requested RPM lint run and an upgrade/verification test could not be performed here.
