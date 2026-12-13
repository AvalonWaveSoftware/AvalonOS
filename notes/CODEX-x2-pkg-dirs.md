# x2-pkg-dirs notes

- Added explicit directory ownership to the dnf-config, integrity and software-center RPM file lists, including both levels of the DNF actions directory and each integrity systemd drop-in directory. Shared directories are listed in each subpackage that ships files beneath them.
- The directory checker does not consult Requires in either RPM or tree mode. Consequently, the system directories identified in the brief must be listed as directories for this version of the checker; integrity already requires libdnf5-plugin-actions. These directories can also be owned by Fedora packages, so their attributes are specified consistently as root:root, 0755.
- CERT self-check: FIO06-C: new directory entries specify mode and ownership explicitly; no shipped file contents or file permissions were changed. MSC41-C: no secrets, credentials, or logging were added.
- Validation: `scripts/check-packaged-dirs.sh --tree` passes; `git diff --check` passes.
- Gap: RPM and rpmbuild are unavailable on this machine, and no built AvalonOS RPMs are present. Building the Fedora RPMs and running `scripts/check-packaged-dirs.sh --iso-repo` on them remains necessary to verify the actual payloads and shared-directory attributes against Fedora packages.
