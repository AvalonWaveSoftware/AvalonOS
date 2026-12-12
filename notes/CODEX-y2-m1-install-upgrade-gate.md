# Install and upgrade gate

Added the optional Podman gate for fresh and previous-release RPM installs. It extracts the final kickstart marker commands and migration unit ExecStart lines, checks unit ordering, constructs a container boot fixture, and checks migration state, baseline verification, and hardening results. The runner uses --prev-repo to enable it.

CERT self-check: command results are checked or recorded, paths and arguments are quoted, container execution uses fixed paths and a fixed PATH, temporary files use mktemp, mounts are read-only, and no secrets are introduced. Container cleanup is trapped. Expected container-only hardening failures are restricted to RPM verification and boot identity failures; other failures remain fatal.

Validation: bash syntax checks passed; an invocation with empty repositories checked ordering and extraction and correctly reported both container starts as failures. Podman and shellcheck are unavailable on this host, and the release RPM repositories were not provided, so the real package paths and shellcheck could not be run here. The synthetic boot fixture is not a substitute for VM boots.
