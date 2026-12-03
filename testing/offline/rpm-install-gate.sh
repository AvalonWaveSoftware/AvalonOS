#!/usr/bin/env bash
# Install the kickstart Fedora set, then every built AvalonOS RPM into a
# fresh Fedora 44 installroot. Run as root in fedora:44:
#   rpm-install-gate.sh --repo /path/to/built/repo
# Freeze gate list: run next to rpmlint-all-test.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

fail() { echo "rpm-install-gate: FAIL: $*" >&2; exit 1; }
if (( $# != 2 )) || [[ $1 != --repo || -z $2 ]]; then
    echo "Usage: $0 --repo RPMDIR" >&2
    fail "a built RPM directory is required"
fi
repo=$2
[[ -d $repo ]] || fail "RPM directory does not exist: $repo"
[[ -f $ROOT/kickstart/packages.inc ]] || fail "missing kickstart/packages.inc"
command -v dnf >/dev/null 2>&1 || fail "dnf is required (run in fedora:44)"
command -v rpm >/dev/null 2>&1 || fail "rpm is required (run in fedora:44)"
[[ -r /etc/os-release ]] || fail "cannot identify Fedora 44"
# shellcheck disable=SC1091
. /etc/os-release
[[ ${ID:-} == fedora && ${VERSION_ID:-} == 44 ]] || fail "Fedora 44 is required"
[[ $(id -u) == 0 ]] || fail "root privileges are required for the installroot"

# Kickstart entries are single package/group tokens, optionally followed by a
# comment. Reject unsupported syntax rather than silently omitting part of it.
packages=(); excludes=(); have_audit_rules=0
while IFS= read -r line || [[ -n $line ]]; do
    line=${line%%#*}
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z $line ]] && continue
    [[ $line != *[[:space:]]* ]] || fail "unsupported packages.inc entry: $line"
    case $line in
        -*) [[ ${#line} -gt 1 ]] || fail "empty exclusion"; excludes+=("${line#-}") ;;
        @^custom-environment) ;; # Anaconda's custom selection, not a Fedora comps environment.
        avalonos-*) ;; # Installed from the built RPM directory below.
        *) packages+=("$line"); [[ $line != audit-rules ]] || have_audit_rules=1 ;;
    esac
done < "$ROOT/kickstart/packages.inc"
(( ${#packages[@]} > 0 )) || fail "no Fedora packages or groups found"
for excluded in "${excludes[@]}"; do
    [[ $excluded != audit-rules ]] || fail "audit-rules is excluded by packages.inc"
done
(( have_audit_rules )) || packages+=(audit-rules)

# rpmfusion-*-release is in the kickstart set but is not always present in
# the default Fedora repos (it is typically added from rpmfusion.org).
# Omit only those two, loudly, so the rest of the transaction can still
# prove the audit-rules vs avalonos-cis file conflict.
available=()
for pkg in "${packages[@]}"; do
    case $pkg in
        rpmfusion-free-release|rpmfusion-nonfree-release)
            if ! dnf repoquery --quiet --available --whatprovides "$pkg" >/dev/null 2>&1 \
                || ! dnf repoquery --quiet --available "$pkg" 2>/dev/null | grep -q .; then
                echo "rpm-install-gate: NOTE omitting $pkg (not in configured Fedora repos)"
                continue
            fi
            ;;
    esac
    available+=("$pkg")
done
packages=("${available[@]}")
(( ${#packages[@]} > 0 )) || fail "no Fedora packages remain after repo checks"

# Include nested repo layouts and preserve names containing whitespace.
rpms=()
while IFS= read -r -d '' file; do rpms+=("$file"); done < <(find "$repo" -type f -name 'avalonos*.rpm' -print0)
(( ${#rpms[@]} > 0 )) || fail "no avalonos*.rpm files found in $repo"
# Paths beginning with '-' must not be interpreted as dnf options.
for i in "${!rpms[@]}"; do
    [[ ${rpms[i]} == /* ]] || rpms[i]="$(pwd)/${rpms[i]}"
done

cleanup() {
    if [[ -n ${T:-} && -d ${T}/root ]]; then
        for m in proc sys dev; do
            if mountpoint -q "$T/root/$m" 2>/dev/null; then
                umount "$T/root/$m" || umount -l "$T/root/$m" || true
            fi
        done
    fi
    rm -rf "${T:-}"
}
T="$(mktemp -d)"; trap cleanup EXIT
# Scriptlets run inside the installroot and inherit this environment.
# A host TMPDIR (for example /out/gate-tmp) does not exist in the
# installroot and makes mktemp in %posttrans fail.  Use the chroot's /tmp.
unset TMPDIR TMP TEMP
opts=(--installroot "$T/root" --use-host-config --releasever=44 --assumeyes --setopt=install_weak_deps=False --setopt=fedora-cisco-openh264.enabled=0)
for excluded in "${excludes[@]}"; do opts+=(--exclude "$excluded"); done
mkdir -p "$T/root"
# A bare installroot has no /proc. audit-refresh reads /proc/mounts in
# %posttrans; systemd-tmpfiles also wants /proc. Mount them when we can.
if [[ $(id -u) == 0 ]]; then
    mkdir -p "$T/root/proc" "$T/root/sys" "$T/root/dev"
    if mount -t proc proc "$T/root/proc"; then
        mount -t sysfs sysfs "$T/root/sys" || echo "rpm-install-gate: NOTE could not mount sysfs in the installroot" >&2
        mount --bind /dev "$T/root/dev" || echo "rpm-install-gate: NOTE could not bind /dev in the installroot" >&2
    else
        echo "rpm-install-gate: NOTE could not mount /proc in the installroot; scriptlets that need it may fail" >&2
    fi
fi
echo "rpm-install-gate: installing Fedora kickstart packages and groups"
if ! dnf "${opts[@]}" install "${packages[@]}"; then
    fail "Fedora transaction failed; see dnf output above"
fi
echo "rpm-install-gate: installing ${#rpms[*]} AvalonOS RPMs"
if ! dnf "${opts[@]}" install "${rpms[@]}"; then
    fail "AvalonOS transaction failed; see dnf output above for conflicts"
fi
echo "rpm-install-gate: PASS"
