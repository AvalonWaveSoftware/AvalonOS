#!/usr/bin/env bash
# Install offline QA dependencies in a Fedora gate container.
set -euo pipefail
if (( EUID != 0 )); then
    echo "Run as root in the Fedora gate container." >&2
    exit 1
fi
# Fedora 44 supplies cargo-deny 0.21.0; the advisory gate checks its pin.
# auditd-conf-gate also needs --cap-add SYS_ADMIN (unshare) and SYS_NICE.
dnf install -y cargo-deny python3-pwquality cracklib-dicts parted audit procps-ng util-linux util-linux-script tuigreet niri openscap-scanner wl-clipboard
printf '%s\n' 'For signed RPMs, set AVALONOS_RPMLINT_PUBKEY to the path of a trusted public key before running rpmlint-all-test.sh.'
