# Install and upgrade gate Cisco repository

The host-side Podman gate enables the Cisco OpenH264 repository in the container configuration and excludes the openh264 package from each RPM transaction. Both paths check the enabled repository list after installation. Failed installs print the last 80 lines of captured output. The gate runner records a skip with host-run instructions when Podman is unavailable.

CERT self-check: ERR33-C: installation, repository listing, and output-tail failures are checked and recorded; STR02-C: existing mount path validation and quoted arguments are retained, and the repository identifier is fixed; ENV03-C: the install gate retains its fixed PATH and locale and invokes fixed container command paths.

Verification: shell syntax and git diff whitespace checks passed; a repository-file fixture confirmed the edit is scoped to the intended section. Full Fedora/Podman install and upgrade testing requires Podman and built current and previous RPM repositories, which were not available for this verification.
