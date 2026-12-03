#!/usr/bin/env bash
# Check the NIST source and exercise chrony's configuration parser when present.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
source_file="$ROOT/overlay/etc/chrony.d/avalonos-nist.conf"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

check_source() {
    # Keep this deliberately strict: only the one intended source is allowed.
    awk '
        { sub(/#.*/, "") }
        NF == 0 { next }
        {
            count++
            if (NF != 4 || $1 != "server" || $2 != "time.nist.gov" ||
                $3 != "minpoll" || $4 !~ /^[0-9]+$/ || $4 + 0 < 6)
                bad = 1
        }
        END { exit !(count == 1 && !bad) }
    ' "$1"
}

if ! check_source "$source_file"; then
    echo "FAIL: invalid NIST source" >&2
    exit 1
fi
echo "ok: NIST source has one server, minpoll >= 6, and no burst options or other directives"
printf '%s\n' 'server time.nist.gov minpoll 6 iburst' > "$tmp/negative.conf"
if check_source "$tmp/negative.conf"; then
    echo "FAIL: checker accepted iburst negative control" >&2
    exit 1
fi
echo "ok: checker rejects iburst negative control"

dropin="$ROOT/overlay/usr/lib/systemd/system/chronyd.service.d/50-avalonos-nist.conf"
wrapper="$ROOT/overlay/usr/share/avalonos/chrony/chrony.conf"
grep -qx 'ExecStart=' "$dropin" || { echo "FAIL: drop-in does not reset ExecStart" >&2; exit 1; }
grep -qx 'ExecStart=/usr/sbin/chronyd -n -f /usr/share/avalonos/chrony/chrony.conf $OPTIONS' "$dropin" \
    || { echo "FAIL: drop-in ExecStart is not the wrapper with \$OPTIONS" >&2; exit 1; }
grep -qx 'include /etc/chrony.conf' "$wrapper" || { echo "FAIL: wrapper does not include /etc/chrony.conf" >&2; exit 1; }
grep -qx 'confdir /etc/chrony.d' "$wrapper" || { echo "FAIL: wrapper does not read /etc/chrony.d" >&2; exit 1; }
echo "ok: chronyd drop-in uses the wrapper; wrapper includes /etc/chrony.conf and /etc/chrony.d"

if command -v chronyd >/dev/null 2>&1; then
    mkdir "$tmp/chrony.d"
    cp "$source_file" "$tmp/chrony.d/avalonos-nist.conf"
    base=/etc/chrony.conf
    [[ -r $base ]] || { printf 'pool 2.fedora.pool.ntp.org iburst\n' > "$tmp/base.conf"; base="$tmp/base.conf"; }
    sed -e "s|^include /etc/chrony.conf$|include $base|" -e "s|^confdir /etc/chrony.d$|confdir $tmp/chrony.d|" "$wrapper" > "$tmp/chrony.conf"
    chronyd -p -f "$tmp/chrony.conf" > "$tmp/parsed.conf"
    if ! grep -Eq '^[[:space:]]*server[[:space:]]+time\.nist\.gov([[:space:]]|$)' "$tmp/parsed.conf"; then
        echo "FAIL: chronyd did not load the NIST source" >&2
        exit 1
    fi
    if ! grep -Eq '^[[:space:]]*pool[[:space:]]+2\.fedora\.pool\.ntp\.org' "$tmp/parsed.conf"; then
        echo "FAIL: the Fedora pool from $base was lost" >&2
        exit 1
    fi
    echo "ok: chronyd parsed the wrapper: Fedora pool kept, time.nist.gov added"
    # Negative control: Fedora's chrony.conf alone does not read /etc/chrony.d.
    if [[ $base == /etc/chrony.conf ]] && chronyd -p -f /etc/chrony.conf | grep -q 'time\.nist\.gov'; then
        echo "FAIL: negative control: plain chrony.conf already had time.nist.gov" >&2; exit 1
    fi
    echo "ok: negative control: plain /etc/chrony.conf has no time.nist.gov"
else
    echo "SKIP: chronyd is not installed; parser check not run"
fi
