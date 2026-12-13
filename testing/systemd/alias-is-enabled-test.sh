#!/usr/bin/env bash
# Run on Linux with Podman: sudo bash testing/systemd/alias-is-enabled-test.sh
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
name="avalonos-alias-test-$$"
tmpdir=$(mktemp -d)
cleanup() { podman rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$tmpdir"; }
trap cleanup EXIT
podman run -d --name "$name" --systemd=always fedora:44 /sbin/init >/dev/null
podman exec "$name" dnf -y install dnf5-plugin-automatic
# Command substitution strips trailing newlines, so capture bytes in files and compare.
podman exec "$name" systemctl is-enabled dnf-automatic.timer > "$tmpdir/alias"
printf 'alias\n' | cmp -s - "$tmpdir/alias"
podman exec "$name" systemctl show -p Id --value dnf-automatic.timer > "$tmpdir/target"
printf 'dnf5-automatic.timer\n' | cmp -s - "$tmpdir/target"
printf '%s\n' 'Real systemd outputs match the sc-helper alias parser fixtures.'
