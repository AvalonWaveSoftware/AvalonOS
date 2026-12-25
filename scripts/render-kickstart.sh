#!/usr/bin/env bash
# Render kickstart/AvalonOS.ks into a finished kickstart.
#   render-kickstart.sh OUT                 default /ks.cfg (interactive disk picker)
#   render-kickstart.sh --erase-all OUT     /ks-erase-all.cfg (ERASES ALL DISKS entry only)
# - MODE     -> default: "graphical" (Anaconda spokes for Time & Date, User,
#               optional Root, and custom GRUB password spoke); erase-all:
#               "cmdline" (unattended VM/testing install)
# - TIMEZONE -> default: omitted (Time & Date spoke); erase-all: America/Chicago
# - AUTH     -> default: omitted (root locked by default, editable in Root
#               Account spoke; no user/password/hash in kickstart); erase-all:
#               "rootpw --lock"
# - STORAGE  -> default: %include of the picker's output; erase-all: static
#               zerombr + clearpart --all --initlabel, then %include of the
#               output of its non-interactive %pre
# - PRE      -> default: %pre running kickstart/avalonos-diskpick.sh; erase-all:
#               %pre running kickstart/avalonos-erase-all-pre.sh. Both inline
#               kickstart/avalonos-storage-layout.sh (explicit CIS LVM layout,
#               no autopart; CLI block stripped) and kickstart/avalonos-lsblk.sh
#               (lsblk -P parser)
# - PACKAGES -> kickstart/packages.inc (comments and blank lines dropped)
# - INSTGUARD -> both: first %pre, kickstart/avalonos-instguard.sh plus the
#               sha256 manifest of /avalonos/updates.img (P-M1r)
# - TESTSEED -> release (default, AVALONOS_TEST_BUILD=0): a comment, no seed
#               code; QA test builds (AVALONOS_TEST_BUILD=1): install
#               avalonos-testseed from the ISO repo only
#               (--disablerepo='*' --enablerepo=avalonos-local, so system repos
#               such as [avalonos] are not loaded) and carry
#               avalonos.testseed=1 to the system
#               (decision 2026-11-14 11:31 CT)
# The default output must never contain zerombr or an all-drives clearpart
# (AOS-SEC-19); this script refuses to write it otherwise.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mode=interactive
if [ "${1:-}" = --erase-all ]; then mode=erase-all; shift; fi
[ $# -eq 1 ] || { echo "usage: $0 [--erase-all] OUT" >&2; exit 2; }
out="$1"
TEST_BUILD="${AVALONOS_TEST_BUILD:-0}"
case "$TEST_BUILD" in 0|1) ;; *) echo "render-kickstart: AVALONOS_TEST_BUILD must be 0 or 1" >&2; exit 2;; esac
# shellcheck source=scripts/avalonos-keys.sh
. "$ROOT/scripts/avalonos-keys.sh"   # AV_KEY_NAME / AV_KEY_PIN for this build kind (P-L11)
SEED_RE='avalonos[.-]testseed|AVTESTSEED|testseed-user'
BOOTARGS='rhgb quiet audit=1 audit_backlog_limit=8192'
AV_PACKAGES="$(grep -vE '^[[:space:]]*(#|$)' "$ROOT/kickstart/packages.inc")"
# Explicit CIS LVM layout generator (replaces autopart), inlined into both %pre
# scripts: shebang, "set" line and the CLI test block are dropped.
AV_LAYOUT="$(sed -e '1d' -e '/^set -uo pipefail$/d' -e '/^# AV-CLI-BEGIN/,/^# AV-CLI-END/d' "$ROOT/kickstart/avalonos-storage-layout.sh")"
AV_LSBLK="$(sed -e '1d' "$ROOT/kickstart/avalonos-lsblk.sh")"
grep -q '^avalonos_layout()' <<<"$AV_LAYOUT" && ! grep -q 'BASH_SOURCE' <<<"$AV_LAYOUT" \
    || { echo "render-kickstart: storage layout generator missing or CLI block not stripped" >&2; exit 1; }
grep -q '^av_lsblk_eligible()' <<<"$AV_LSBLK" \
    || { echo "render-kickstart: lsblk parser helper missing" >&2; exit 1; }
if [ "$mode" = interactive ]; then
    AV_MODE='graphical'
    AV_TIMEZONE='# timezone selected in Anaconda Time & Date spoke'
    AV_AUTH='# root locked by default; user, optional root, and GRUB password set in Anaconda spokes'
    AV_STORAGE='%include /tmp/avalonos-storage.ks'
    AV_PRE="$(printf '%s\n' '%pre --interpreter=/usr/bin/bash --erroronfail --log=/tmp/avalonos-diskpick.log'
              printf '%s\n' "$AV_LAYOUT"
              printf '%s\n' "$AV_LSBLK"
              sed '1d' "$ROOT/kickstart/avalonos-diskpick.sh"
              printf '%s\n' '%end')"
else
    AV_MODE='cmdline'
    AV_TIMEZONE='timezone America/Chicago --utc'
    AV_AUTH='rootpw --lock'
    AV_STORAGE="$(printf '%s\n' \
        '# ERASES ALL DISKS (menu entry "AUTOMATIC INSTALL - ERASES ALL DISKS" only).' \
        'zerombr' \
        'clearpart --all --initlabel' \
        '# CIS LVM layout and bootloader line: written by the erase-all %pre below.' \
        '%include /tmp/avalonos-storage.ks')"
    AV_PRE="$(printf '%s\n' '%pre --interpreter=/usr/bin/bash --erroronfail --log=/tmp/avalonos-erase-all.log'
              printf '%s\n' "$AV_LAYOUT"
              printf '%s\n' "$AV_LSBLK"
              sed '1d' "$ROOT/kickstart/avalonos-erase-all-pre.sh"
              printf '%s\n' '%end')"
fi
# %post signature verifier, written to /root by the main %post (P-M1).
grep -qx 'AVALONOS_SIGCHECK_EOF' "$ROOT/kickstart/avalonos-sigcheck.py" \
    && { echo "render-kickstart: heredoc marker inside avalonos-sigcheck.py" >&2; exit 1; }
AV_SIGCHECK="$(printf '%s\n' "cat > /root/avalonos-sigcheck.py <<'AVALONOS_SIGCHECK_EOF'"
               cat "$ROOT/kickstart/avalonos-sigcheck.py"
               printf '%s\n' 'AVALONOS_SIGCHECK_EOF')"
# Installer guard (P-M1r): pins the content of /avalonos/updates.img.
MANIFEST="$("$ROOT/scripts/build-updates-img.sh" --manifest)"
[ -n "$MANIFEST" ] || { echo "render-kickstart: empty updates.img manifest" >&2; exit 1; }
AV_INSTGUARD="$(printf '%s\n' '%pre --interpreter=/usr/bin/bash --erroronfail --log=/tmp/avalonos-instguard.log'
                printf '%s\n' "cat > /tmp/avalonos-updates.sha256 <<'AVALONOS_MANIFEST_EOF'"
                printf '%s\n' "$MANIFEST"
                printf '%s\n' 'AVALONOS_MANIFEST_EOF'
                sed '1d' "$ROOT/kickstart/avalonos-instguard.sh"
                printf '%s\n' '%end')"
if [ "$TEST_BUILD" = 1 ]; then
    AV_TESTSEED="$(cat <<'AV_TS_EOF'
# ==== QA TEST BUILD ONLY (AVALONOS_TEST_BUILD=1). Never in a release ISO. ====
# Scope to the ISO repo only. An unscoped dnf also loads system repos,
# including [avalonos] on the production tree, which the TEST key cannot verify.
dnf -y --setopt=install_weak_deps=False \
    --disablerepo='*' \
    --enablerepo=avalonos-local \
    --repofrompath=avalonos-local,"file://$REPO" \
    --setopt=avalonos-local.gpgcheck=1 \
    --setopt=avalonos-local.repo_gpgcheck=1 \
    --setopt=avalonos-local.gpgkey=file:///etc/pki/rpm-gpg/@AVALONOS_KEY_NAME@ \
    --setopt=avalonos-local.skip_if_unavailable=0 \
    install avalonos-testseed
audit_signatures
# Carry avalonos.testseed=1 from the installer to the installed system
# (harmless without the AVTESTSEED disk; see avalonos-testseed).
if grep -qw 'avalonos.testseed=1' /proc/cmdline && command -v grubby >/dev/null; then
    grubby --update-kernel=ALL --args='avalonos.testseed=1'
fi
AV_TS_EOF
)"
else
    AV_TESTSEED='# (release build: no test seed)'
fi
AV_TESTSEED="${AV_TESTSEED//@AVALONOS_KEY_NAME@/$AV_KEY_NAME}"
export AV_MODE AV_TIMEZONE AV_AUTH AV_PACKAGES AV_STORAGE AV_PRE AV_SIGCHECK AV_INSTGUARD AV_TESTSEED AV_KEY_NAME AV_KEY_PIN
awk '
$0 == "@AVALONOS_MODE@"     { print ENVIRON["AV_MODE"]; next }
$0 == "@AVALONOS_TIMEZONE@" { print ENVIRON["AV_TIMEZONE"]; next }
$0 == "@AVALONOS_PACKAGES@" { print ENVIRON["AV_PACKAGES"]; next }
$0 == "@AVALONOS_STORAGE@"  { print ENVIRON["AV_STORAGE"]; next }
$0 == "@AVALONOS_PRE@"      { print ENVIRON["AV_PRE"]; next }
$0 == "@AVALONOS_INSTGUARD@" { print ENVIRON["AV_INSTGUARD"]; next }
$0 == "@AVALONOS_SIGCHECK@" { print ENVIRON["AV_SIGCHECK"]; next }
$0 == "@AVALONOS_TESTSEED@" { print ENVIRON["AV_TESTSEED"]; next }
$0 == "@AVALONOS_AUTH@"     { print ENVIRON["AV_AUTH"]; next }
{ gsub(/@AVALONOS_KEY_NAME@/, ENVIRON["AV_KEY_NAME"]); gsub(/@AVALONOS_KEY_PIN@/, ENVIRON["AV_KEY_PIN"]); print }' "$ROOT/kickstart/AvalonOS.ks" > "$out"
chmod 644 "$out"
if grep -q '@AVALONOS_' "$out"; then echo "render-kickstart: unreplaced placeholder in $out" >&2; exit 1; fi
# P-L11: a kickstart trusts exactly one AvalonOS key, the one of its build kind.
if grep -Eqi "$AV_OTHER_NAME_RE|$AV_OTHER_PIN" "$out" || ! grep -q "=$AV_KEY_PIN\$" "$out"; then
    echo "render-kickstart: $out must pin only $AV_KEY_NAME ($AV_KEY_PIN)" >&2; exit 1
fi
# QA r6 FAIL 1: nothing may be used after %post deleted it.
"$ROOT/scripts/check-ks-order.sh" "$out" || { echo "render-kickstart: use after delete in $out" >&2; exit 1; }
if [ "$TEST_BUILD" = 0 ] && grep -Eq "$SEED_RE" "$out"; then
    echo "render-kickstart: test-seed content in a release kickstart" >&2; exit 1
fi
# shellcheck disable=SC2016  # literal $ in the crypt-hash pattern
if grep -Eq '^(user |rootpw --(iscrypted|plaintext))|--password|\$(y|gy|6|5|2b)\$' "$out"; then
    echo "render-kickstart: credential or hash in $out (not allowed)" >&2; exit 1
fi
if [ "$mode" = interactive ] && grep -Eq '(^|[^-])zerombr|clearpart --all' "$out"; then
    echo "render-kickstart: default kickstart must not contain zerombr / clearpart --all" >&2; exit 1
fi
