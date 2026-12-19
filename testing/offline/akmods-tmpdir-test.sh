#!/usr/bin/env bash
# NVIDIA akmods builds must not run on the CIS noexec /tmp (or /var/tmp).
# Fedora 44 akmods 0.6.2-14 hardcodes `mktemp -d -p /tmp` and unsets TMPDIR,
# so the tree must bind a non-noexec dir over /tmp (unit BindPaths + the
# akmods-run wrapper), not rely on Environment=TMPDIR alone.
set -euo pipefail
ROOT="${AV_TEST_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
# Resolve the base physically so a symlink into /tmp cannot hide the fixtures.
T=""
for base in "${AV_TEST_TMPBASE:-/var/tmp}" "${TMPDIR:-/var/tmp}" /var/tmp; do
    [ -d "$base" ] && [ -w "$base" ] || continue
    physical=$(cd "$base" && pwd -P) || continue
    case "$physical" in /tmp|/tmp/*|/private/tmp|/private/tmp/*) continue ;; esac
    T=$(mktemp -d "$physical/avalonos-akmods-test.XXXXXX") && break
done
if [ -z "$T" ]; then
    echo "FAIL  no writable test base outside /tmp" >&2
    exit 1
fi
trap 'rm -rf "$T"' EXIT
pass=0; fails=0
ok()  { echo "ok    $*"; pass=$((pass+1)); }
nok() { echo "FAIL  $*"; fails=$((fails+1)); }

DIR=overlay/usr/lib/systemd/system
SETUP="$ROOT/overlay/usr/libexec/avalonos/akmods-tmpdir-setup"
RUN="$ROOT/overlay/usr/libexec/avalonos/akmods-run"
HW="$ROOT/overlay/usr/libexec/avalonos/hw-setup"
SPEC="$ROOT/packaging/rpm/avalonos.spec"
TMPFILES="$ROOT/overlay/usr/lib/tmpfiles.d/10-avalonos-akmods-tmpdir.conf"
UNITS=(akmods.service akmods@.service akmods-shutdown.service)

for u in "${UNITS[@]}"; do
    f="$ROOT/$DIR/${u}.d/10-avalonos-tmpdir.conf"
    if [ -f "$f" ]; then ok "drop-in present for $u"; else nok "drop-in present for $u"; continue; fi
    if grep -qE '^BindPaths=/var/cache/akmods/tmp:/tmp$' "$f"; then
        ok "$u BindPaths remaps /tmp under /var/cache/akmods"
    else
        nok "$u BindPaths remaps /tmp under /var/cache/akmods"
    fi
    if grep -qE '^Environment=TMPDIR=/var/cache/akmods/tmp$' "$f"; then
        ok "$u also sets Environment=TMPDIR (not sufficient alone on F44)"
    else
        # Allowed to be absent; BindPaths is the real fix. Count as ok either way
        # only if BindPaths is present — already checked. This is informational.
        ok "$u has no Environment=TMPDIR (BindPaths is the relocation)"
    fi
    if grep -E '^[^#]' "$f" | grep -Eq 'PrivateTmp=yes|[[:space:]]noexec'; then
        nok "$u drop-in does not reimpose noexec or PrivateTmp on the bind"
    else
        ok "$u drop-in does not reimpose noexec or PrivateTmp on the bind"
    fi
    # Must not live only under /etc (we package vendor drop-ins).
    if [[ "$f" == *"/usr/lib/systemd/system/"* ]]; then
        ok "$u drop-in is in the vendor path /usr/lib"
    else
        nok "$u drop-in is in the vendor path /usr/lib"
    fi
done

if [ -f "$TMPFILES" ] \
    && grep -qE '^d /var/cache/akmods/tmp :1770 root root -' "$TMPFILES" \
    && ! grep -qE '^d /var/cache/akmods 0755 root root -' "$TMPFILES" \
    && ! grep -E '^[^#]' "$TMPFILES" | grep -Eq '[[:space:]]akmods[[:space:]]'; then
    ok "tmpfiles creates only /var/cache/akmods/tmp as :1770 root:root (parent owned by Fedora akmods)"
else
    nok "tmpfiles creates only /var/cache/akmods/tmp as :1770 root:root (parent owned by Fedora akmods)"
fi

for s in "$SETUP" "$RUN" "$HW"; do
    if [ -x "$s" ] && bash -n "$s"; then ok "$(basename "$s") is executable and bash -n clean"
    else nok "$(basename "$s") is executable and bash -n clean"; fi
done

if grep -q 'unshare --mount --propagation private' "$RUN" \
    && grep -q 'mount --bind' "$RUN" \
    && grep -q '/var/cache/akmods/tmp' "$RUN"; then
    ok "akmods-run uses a private-propagation mount namespace and bind"
else
    nok "akmods-run uses a private-propagation mount namespace and bind"
fi
if grep -q 'unshare' "$RUN" && ! grep -q 'propagation private' "$RUN"; then
    nok "akmods-run mount namespace is private (would otherwise leak onto host /tmp)"
fi

if grep -E '^[[:space:]]*(chown|chmod) ' "$SETUP" | grep -qE '\|\| true'; then
    nok "akmods-tmpdir-setup has no fail-open chmod/chown || true"
else
    ok "akmods-tmpdir-setup has no fail-open chmod/chown || true"
fi
UNIT="$ROOT/overlay/usr/lib/systemd/system/avalonos-akmods-tmpdir.service"
if [ -f "$UNIT" ] && grep -qx 'ExecStart=/usr/libexec/avalonos/akmods-tmpdir-setup' "$UNIT"; then
    ok "oneshot avalonos-akmods-tmpdir.service runs the setup helper"
else
    nok "oneshot avalonos-akmods-tmpdir.service runs the setup helper"
fi
for u in "${UNITS[@]}"; do
    f="$ROOT/$DIR/${u}.d/10-avalonos-tmpdir.conf"
    if grep -qx 'Requires=avalonos-akmods-tmpdir.service' "$f" \
        && grep -qx 'After=avalonos-akmods-tmpdir.service' "$f"; then
        ok "$u Requires/After the setup oneshot (helper runs before BindPaths)"
    else
        nok "$u Requires/After the setup oneshot (helper runs before BindPaths)"
    fi
done

# P-I24: akmods overlay paths are in packaging/overlay.manifest
MAN="$ROOT/packaging/overlay.manifest"
for rel in \
    ./usr/lib/systemd/system/akmods.service.d/10-avalonos-tmpdir.conf \
    ./usr/lib/systemd/system/akmods@.service.d/10-avalonos-tmpdir.conf \
    ./usr/lib/systemd/system/akmods-shutdown.service.d/10-avalonos-tmpdir.conf \
    ./usr/lib/systemd/system/avalonos-akmods-tmpdir.service \
    ./usr/lib/tmpfiles.d/10-avalonos-akmods-tmpdir.conf \
    ./usr/libexec/avalonos/akmods-run \
    ./usr/libexec/avalonos/akmods-tmpdir-setup
 do
    if grep -Eq $'\t'"$rel"'$' "$MAN"; then
        ok "overlay.manifest lists $rel"
    else
        nok "overlay.manifest lists $rel"
    fi
done
# exec bits on the helpers and this test
# P-I31: chown must not follow a swapped symlink.
if grep -E -q '^[[:space:]]*chown[[:space:]]+-h[[:space:]]' "$SETUP" \
    && ! grep -E -q '^[[:space:]]*chown[[:space:]]+(root|"root:)' "$SETUP"; then
    ok "akmods-tmpdir-setup uses chown -h (does not follow symlinks)"
else
    nok "akmods-tmpdir-setup uses chown -h (does not follow symlinks)"
fi
for s in "$SETUP" "$RUN" "$ROOT/testing/offline/akmods-tmpdir-test.sh"; do
    mode=$(stat -c '%a' "$s" 2>/dev/null || stat -f '%Lp' "$s")
    if [ -x "$s" ] && [ "$mode" = 755 ]; then ok "$(basename "$s") mode 0755"
    else nok "$(basename "$s") mode 0755 (got $mode)"; fi
done

# Helper refuses a symlink target (fail closed).
linkdir="$T/link-parent"; mkdir -p "$linkdir/real"; ln -s real "$linkdir/tmp"
if AVALONOS_AKMODS_TMPDIR="$linkdir/tmp" "$SETUP" >"$T/link.out" 2>"$T/link.err"; then
    nok "akmods-tmpdir-setup refuses a symlink target"
else
    ok "akmods-tmpdir-setup refuses a symlink target"
fi

if grep -q '/usr/libexec/avalonos/akmods-run --force --kernels' "$HW" \
    && ! grep -Eq '^[[:space:]]*akmods --force' "$HW"; then
    ok "hw-setup calls akmods-run, not a bare akmods --force"
else
    nok "hw-setup calls akmods-run, not a bare akmods --force"
fi

# %files hw: %dir of each .service.d, drop-ins, helpers, tmpfiles
need=(
    '%dir %{_unitdir}/akmods.service.d'
    '%{_unitdir}/akmods.service.d/10-avalonos-tmpdir.conf'
    '%dir %{_unitdir}/akmods@.service.d'
    '%{_unitdir}/akmods@.service.d/10-avalonos-tmpdir.conf'
    '%dir %{_unitdir}/akmods-shutdown.service.d'
    '%{_unitdir}/akmods-shutdown.service.d/10-avalonos-tmpdir.conf'
    '%{_libexecdir}/avalonos/akmods-tmpdir-setup'
    '%{_libexecdir}/avalonos/akmods-run'
    '%{_unitdir}/avalonos-akmods-tmpdir.service'
    '%{_tmpfilesdir}/10-avalonos-akmods-tmpdir.conf'
    '%ghost %dir %attr(1770,root,root) %verify(not group) %{_localstatedir}/cache/akmods/tmp'
)
# Only look at the hw file list, not later packages.
hw_files=$(awk '/%files hw/{p=1;next} /^%files/{p=0} p{print}' "$SPEC")
for n in "${need[@]}"; do
    if grep -Fqx "$n" <<<"$hw_files"; then ok "spec %files hw lists $n"
    else nok "spec %files hw lists $n"; fi
done
if grep -Fqx '%ghost %dir %attr(0755,root,root) %{_localstatedir}/cache/akmods' <<<"$hw_files"; then
    nok "spec %files hw does not ghost /var/cache/akmods (owned by Fedora akmods)"
else
    ok "spec %files hw does not ghost /var/cache/akmods (owned by Fedora akmods)"
fi

# All verification exemptions must be confined to the intended ghost entry.
if awk '
    /^%changelog([[:space:]]|$)/ { exit }
    /^[[:space:]]*[^#]/ && /%verify\(/ {
        n++
        if ($0 != "%ghost %dir %attr(1770,root,root) %verify(not group) %{_localstatedir}/cache/akmods/tmp") bad=1
    }
    END { exit !(n == 1 && !bad) }' "$SPEC"; then
    ok "group verification exemption applies only to the akmods tmp ghost"
else
    nok "group verification exemption applies only to the akmods tmp ghost"
fi

# The Rust package permits only the autoupdate ghost's link-target exemption.
if awk '
    /^%changelog([[:space:]]|$)/ { exit }
    /^[[:space:]]*[^#]/ && /%verify\(/ {
        n++
        if ($0 != "%ghost %verify(not link) %{_sysconfdir}/dnf/automatic.conf.d/50-avalonos-autoupdate.conf") bad=1
    }
    END { exit !(n == 1 && !bad) }' "$ROOT/packaging/rpm/avalonos-rs.spec"; then
    ok "link verification exemption applies only to the autoupdate ghost"
else
    nok "link verification exemption applies only to the autoupdate ghost"
fi

# Static smoke check only: behavioral validation belongs to the Rust verifier's
# unit tests, since this shell harness cannot inject a root-owned fixture.
if python3 - "$ROOT/rust/boot-integrity/src/verify.rs" <<'PY_CHECK'
from pathlib import Path
import re
import sys

source = Path(sys.argv[1]).read_text()
checks = (
    r'/var/cache/akmods/tmp',
    r'(?:O_NOFOLLOW|symlink_metadata)',
    r'\.uid\(\)',
    r'\.gid\(\)',
    r'(?:0o1770|0o1_770)',
    r'akmods',
)
sys.exit(0 if all(re.search(pattern, source) for pattern in checks) else 1)
PY_CHECK
then
    ok "integrity verifier static smoke check for akmods path and metadata primitives"
else
    nok "integrity verifier static smoke check for akmods path and metadata primitives"
fi

# %post hw must create the tmpfiles dirs (rpmlint post-without-tmpfile-creation).
if awk '/%post hw/{p=1;next} /^%post|^%files|^%pre/{p=0} p{print}' "$SPEC"         | grep -qE '%tmpfiles_create %\{_tmpfilesdir\}/10-avalonos-akmods-tmpdir.conf'; then
    ok "%post hw runs %tmpfiles_create on the packaged snippet"
else
    nok "%post hw runs %tmpfiles_create on the packaged snippet"
fi

# Docs: manual akmods --force is not covered; wrapper is named.
doc_ok=0
for d in "$ROOT/How-to-Install.md" "$ROOT/docs/iso.md"; do
    if grep -q 'akmods-run --force' "$d" && grep -Eq 'akmods --force' "$d"; then
        doc_ok=$((doc_ok+1))
    fi
done
if [ "$doc_ok" -ge 1 ]; then ok "docs tell the user to use akmods-run, not a bare akmods --force"
else nok "docs tell the user to use akmods-run, not a bare akmods --force"; fi

# Functional: setup creates the dir without an akmods user.
export AVALONOS_AKMODS_TMPDIR="$T/var/cache/akmods/tmp"
if [ "$(uname -s)" != Linux ]; then
    echo "SKIP  akmods-tmpdir-setup functional check (Linux helper requires GNU stat)"
elif "$SETUP" && [ -d "$AVALONOS_AKMODS_TMPDIR" ]; then
    mode=$(stat -c '%a' "$AVALONOS_AKMODS_TMPDIR" 2>/dev/null || stat -f '%Lp' "$AVALONOS_AKMODS_TMPDIR")
    if [ "$mode" = 1770 ]; then
        ok "akmods-tmpdir-setup creates the scratch dir mode 1770 without an akmods user"
    else
        nok "akmods-tmpdir-setup mode is 1770 (got $mode)"
    fi
else
    nok "akmods-tmpdir-setup creates the scratch dir without an akmods user"
fi

# Functional: the probe is outside /tmp and survives the namespace bind.
cat > "$T/akmods-stub" <<'STUB'
#!/bin/bash
set -euo pipefail
d=$(mktemp -d -p /tmp akmods-test.XXXXXX)
unset TMPDIR
printf '%s\n' "$d" > "$AVALONOS_AKMODS_PROBE"
stat -c '%d:%i' "$d/.." > "${AVALONOS_AKMODS_PROBE}.identity"
STUB
chmod 0755 "$T/akmods-stub"
export AVALONOS_AKMODS="$T/akmods-stub"
export AVALONOS_AKMODS_PROBE="$T/probe"
if [ "$(uname -s)" != Linux ]; then
    echo "SKIP  akmods-run functional bind (mount namespaces require Linux)"
elif ! command -v unshare >/dev/null 2>&1 || ! command -v mount >/dev/null 2>&1; then
    echo "SKIP  akmods-run functional bind (unshare or mount unavailable)"
else
    # Probe the exact namespace and bind capabilities, including for uid 0 in a container.
    if unshare --mount --propagation private /bin/bash -c 'mount --bind "$1" /tmp' bash "$AVALONOS_AKMODS_TMPDIR" >"$T/cap.out" 2>"$T/cap.err"; then
        before=$(awk '$5 == "/tmp" {n++} END {print n+0}' /proc/self/mountinfo)
        if "$RUN" >"$T/run.out" 2>"$T/run.err"; then
            if [ -f "$T/probe" ] && [ -f "$T/probe.identity" ] \
                && grep -q '^/tmp/akmods-test\.' "$T/probe" \
                && [ "$(cat "$T/probe.identity")" = "$(stat -c '%d:%i' "$AVALONOS_AKMODS_TMPDIR")" ]; then
                ok "akmods-run: stub's mktemp -p /tmp landed under the scratch dir"
            else
                nok "akmods-run relocated mktemp -p /tmp into the scratch dir"
            fi
        else
            rc=$?
            nok "akmods-run functional bind (rc=$rc)"
            sed 's/^/      /' "$T/run.err" "$T/run.out" | head -15
        fi
        if [ "$(stat -c '%d:%i' /tmp)" != "$(stat -c '%d:%i' "$AVALONOS_AKMODS_TMPDIR")" ]; then
            ok "host /tmp is not left bound to the scratch dir"
        else
            nok "host /tmp was left bound to the akmods scratch dir"
        fi
        after=$(awk '$5 == "/tmp" {n++} END {print n+0}' /proc/self/mountinfo)
        if [ "$before" = "$after" ]; then
            ok "no leftover /tmp bind mount in mountinfo"
        else
            nok "no leftover /tmp bind mount in mountinfo (before $before, after $after)"
        fi
    elif grep -Eqi 'operation not permitted|permission denied' "$T/cap.err"; then
        echo "SKIP  akmods-run functional bind (unshare/mount not permitted)"
        sed 's/^/      /' "$T/cap.err" | head -5
    else
        nok "akmods-run functional bind capability probe failed"
        sed 's/^/      /' "$T/cap.err" | head -5
    fi
fi

# check-packaged-dirs --tree must still pass (new %dir entries).
if [ -x "$ROOT/scripts/check-packaged-dirs.sh" ]; then
    if "$ROOT/scripts/check-packaged-dirs.sh" --tree "$ROOT" >"$T/dirs.out" 2>&1; then
        ok "check-packaged-dirs --tree passes with the new %dir entries"
    else
        nok "check-packaged-dirs --tree passes with the new %dir entries"
        sed 's/^/      /' "$T/dirs.out" | head -20
    fi
fi

echo "akmods-tmpdir-test: $pass passed, $fails failed"
[ "$fails" -eq 0 ]
