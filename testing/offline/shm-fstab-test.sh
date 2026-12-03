#!/bin/bash
# Exercise the kickstart block with a substituted fstab and no privileges.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KS="$ROOT/kickstart/AvalonOS.ks"
T=$(mktemp -d "${TMPDIR:-/tmp}/shm-fstab.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
fails=0
ok() { echo "PASS: $1"; }
nok() { echo "FAIL: $1"; fails=$((fails + 1)); }
extract() {
    awk '/AVALONOS_SHM_FSTAB_BEGIN/{p=1;next} /AVALONOS_SHM_FSTAB_END/{p=0} p' "$KS" |
        sed "s|/etc/fstab|$1|g" > "$T/rewrite.sh"
}
extract "$T/fstab"
printf '%s\n' '# keep me' '  # tmpfs /dev/shm tmpfs defaults 0 0' \
    '   tmpfs /dev/shm tmpfs defaults 0 0' '/dev/root / ext4 defaults 0 1' > "$T/fstab"
if bash "$T/rewrite.sh" && [ "$(ls -l "$T/fstab" | cut -c 1-10)" = '-rw-r--r--' ]; then
    ok 'rewrite installs mode 0644'
else nok 'rewrite installs mode 0644'; fi
if [ "$(grep -c '^tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0$' "$T/fstab")" = 1 ] && \
   [ "$(grep -c '^[[:space:]]*[^#[:space:]]\{1,\}[[:space:]]\{1,\}/dev/shm[[:space:]]' "$T/fstab")" = 1 ] && \
   grep -Fxq '# keep me' "$T/fstab" && grep -Fxq '  # tmpfs /dev/shm tmpfs defaults 0 0' "$T/fstab" && \
   grep -Fxq '/dev/root / ext4 defaults 0 1' "$T/fstab"; then
    ok 'indented entry replaced; comments and other mounts retained'
else nok 'indented entry replaced; comments and other mounts retained'; fi
mkdir "$T/dir-fstab"
printf '%s\n' sentinel > "$T/dir-fstab/sentinel"
extract "$T/dir-fstab"
if ! bash "$T/rewrite.sh" 2> "$T/grep-error" && [ -d "$T/dir-fstab" ] && \
   [ "$(cat "$T/dir-fstab/sentinel")" = sentinel ]; then
    ok 'grep read error fails without replacing original'
else nok 'grep read error fails without replacing original'; fi
extract "$T/fstab"
cp "$T/fstab" "$T/before"
cat > "$T/fail-printf" <<'HOOK'
printf() { return 1; }
HOOK
if ! BASH_ENV="$T/fail-printf" bash "$T/rewrite.sh" && cmp -s "$T/before" "$T/fstab"; then
    ok 'printf failure leaves original unchanged'
else nok 'printf failure leaves original unchanged'; fi
awk '/AVALONOS_SHM_FSTAB_BEGIN/{p=1;next} /AVALONOS_SHM_FSTAB_END/{p=0} p' "$KS" > "$T/block"
if grep -Fq 'chmod 0644' "$T/block" && grep -Fq 'chown root:root' "$T/block" && \
   grep -Eq '\[ "\$_avalonos_rc" -gt 1 \]' "$T/block" && \
   grep -Fq '^[[:space:]]*[^#[:space:]]+' "$T/block"; then
    ok 'source contains mode, owner, grep error, and whitespace checks'
else nok 'source contains mode, owner, grep error, and whitespace checks'; fi
printf 'shm-fstab-test: %s failed\n' "$fails"
[ "$fails" -eq 0 ]
