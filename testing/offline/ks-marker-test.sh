#!/usr/bin/env bash
# Check the installer's hardening marker handoff without a Rust source-tree dependency.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

if (( $# > 1 )); then
    printf 'usage: %s [ROOT]\n' "$0" >&2
    exit 2
fi
root=${1:-$(cd -- "$(dirname -- "$0")/../.." && pwd -P)}
ks=$root/kickstart/AvalonOS.ks
if [[ ! -f $ks || ! -r $ks ]]; then
    printf 'FAIL: cannot read kickstart: %s\n' "$ks" >&2
    exit 1
fi

# Track each section separately so only the last %post can satisfy the ordered
# command check. Reject marker references and the old writer in every %post.
if ! awk '
    /^%post([[:space:]]|$)/ {
        if (in_post) { bad = 1; print "nested %post" > "/dev/stderr" }
        in_post = 1; posts++; ended = 0; dir = 0; writer = 0
        next
    }
    /^%end([[:space:]]|$)/ && in_post { in_post = 0; ended = 1; next }
    in_post {
        if (index($0, "PYMARKER")) {
            bad = 1; print "PYMARKER in %post at line " NR > "/dev/stderr"
        }
        if (index($0, "hardening.ok")) {
            bad = 1; print "hardening.ok reference in %post at line " NR > "/dev/stderr"
        }
        if ($0 == "install -d -m 0700 /var/lib/avalonos") dir = 1
        if ($0 == "/usr/libexec/avalonos/hardening-verify --write-marker" && dir) writer = 1
    }
    END {
        if (!posts || in_post || !ended || !writer) {
            bad = 1
            print "final %post lacks ordered marker setup or is unterminated" > "/dev/stderr"
        }
        if (bad) exit 1
    }
' "$ks"; then
    printf 'FAIL: kickstart marker check\n' >&2
    exit 1
fi
printf 'PASS: kickstart marker check\n'
