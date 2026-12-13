#!/bin/bash
# Runs in Fedora 44 with built RPMs at /out/repo and the harness at /e2e.
set -u
set -o pipefail
mkdir -p /ev || exit 1
if ! dnf install -y --disablerepo=fedora-cisco-openh264 --setopt=install_weak_deps=False --nogpgcheck postfix cyrus-sasl-plain polkit dbus-daemon dbus-tools python3 openssl ca-certificates util-linux /out/repo/*.rpm > /ev/dnf.log 2>&1; then
    echo 'RPM installation failed; see /ev/dnf.log' >&2
    exit 1
fi
bash /e2e/e2e.sh 2>&1 | tee /ev/e2e.log
