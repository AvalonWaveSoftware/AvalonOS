#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
if (( $# == 0 )); then
    printf '%s\n' 'usage: gen-dnf-policy.sh REPO...' >&2
    exit 2
fi
# Pass file contents through standard input so a filename cannot become an awk program or assignment.
for file in "$@"; do
    /bin/cat -- "$file"
    printf '\n'
done | /usr/bin/awk '
function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
function bad() { print "invalid or duplicate repository policy" > "/dev/stderr"; exit 1 }
/^[[:space:]]*([#;]|$)/ { next }
{
    line = trim($0)
    if (substr(line, 1, 1) == "[") {
        if (line !~ /^\[[A-Za-z0-9_.:-]+\]$/) bad()
        id = substr(line, 2, length(line)-2)
        selected = (id == "fedora" || id == "updates" || id == "avalonos" || id ~ /^rpmfusion-/)
        if (selected) {
            if (id in ids) bad()
            ids[id] = 1
            value[id, "priority"] = "99"; value[id, "cost"] = "1000"; value[id, "skip_if_unavailable"] = "0"
        }
        next
    }
    if (!selected) next
    pos = index(line, "=")
    if (!pos) bad()
    key = trim(substr(line, 1, pos-1)); v = trim(substr(line, pos+1))
    if (key == "priority" || key == "cost" || key == "skip_if_unavailable") {
        if ((id SUBSEP key) in explicit) bad()
        if (key == "skip_if_unavailable") {
            if (v == "true" || v == "True") v = "1"
            if (v == "false" || v == "False") v = "0"
            if (v != "0" && v != "1") bad()
        } else if (v !~ /^[0-9]+$/) bad()
        explicit[id, key] = 1; value[id, key] = v
    }
}
END {
    for (repo in ids) {
        print repo ".priority=" value[repo, "priority"]
        print repo ".cost=" value[repo, "cost"]
        print repo ".skip_if_unavailable=" value[repo, "skip_if_unavailable"]
    }
}' | /usr/bin/sort
