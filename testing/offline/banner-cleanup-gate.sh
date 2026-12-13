#!/usr/bin/env bash
# Exercise the cleanup in a disposable Fedora 44 container. The EXIT trap
# restores the original files and symlinks even when a test or dnf fails.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
from=; repo=
usage() { echo "usage: $0 [--from-repo OLD_BANNER_REPO] [--repo NEW_REPO]" >&2; exit 2; }
while (( $# )); do
    case $1 in
        --from-repo) (( $# >= 2 )) || usage; [[ -z $from && -d $2 ]] || usage; from=$2; shift 2 ;;
        --repo) (( $# >= 2 )) || usage; [[ -z $repo && -d $2 ]] || usage; repo=$2; shift 2 ;;
        *) usage ;;
    esac
done
printf 'from-repo (old banner build, e.g. combined-g 0.2.0-4): %s; repo (this build): %s\n' "${from:-(none)}" "${repo:-(none)}"
(( EUID == 0 )) || { echo 'Run as root in a disposable Fedora 44 container.' >&2; exit 1; }
[[ -f /etc/fedora-release && $(rpm -E %fedora) == 44 && ( -e /.dockerenv || -e /run/.containerenv ) ]] || { echo 'A disposable Fedora 44 container is required.' >&2; exit 1; }
helper=$root/overlay/usr/libexec/avalonos/cis-remove-legacy-banner
# QA L-2: the RPM path installs the old packages, so it only works once per
# container. Refuse up front with a clear message instead of a dnf no-op.
if [[ -n $from && -n $repo ]] && rpm -q avalonos-cis >/dev/null 2>&1; then
    echo "avalonos-cis is already installed ($(rpm -q avalonos-cis)); the RPM upgrade path needs a fresh disposable container." >&2
    exit 1
fi
[[ -x $helper ]] || { echo "Missing executable helper: $helper" >&2; exit 1; }
work=$(mktemp -d /tmp/banner-cleanup-gate.XXXXXXXX)
paths=(/usr/lib/issue /usr/lib/issue.net /etc/issue /etc/issue.net /etc/motd)
# Save each path itself (not its symlink target); restore all paths on every exit.
for i in "${!paths[@]}"; do
    if [[ -e ${paths[i]} || -L ${paths[i]} ]]; then cp -a -- "${paths[i]}" "$work/original-$i"; fi
done
restore() {
    local i
    for i in "${!paths[@]}"; do
        rm -f -- "${paths[i]}" || :
        if [[ -e $work/original-$i || -L $work/original-$i ]]; then cp -a -- "$work/original-$i" "${paths[i]}" || :; fi
    done
    rm -rf -- "$work" || :
}
trap restore EXIT
trap 'exit 1' HUP INT TERM
if [[ -n $from ]]; then from=$(cd "$from" && pwd); fi
# The upgrade precondition requires the actual old-banner release, not merely
# the previous release. Resolve it before running any fixtures or installing.
if [[ -n $from && -n $repo ]]; then
    mapfile -t oldrpms < <(find "$from" -type f -name 'avalonos-cis-0.2.0-4*.rpm')
    (( ${#oldrpms[@]} == 1 )) || {
        echo "Need exactly one avalonos-cis 0.2.0-4 old-banner RPM in $from; a 0.3.2 previous-release repo is not sufficient." >&2
        exit 1
    }
fi
banner=${AVALONOS_LEGACY_BANNER_FILE:-}
if [[ ! -f $banner ]]; then
    banner=$work/legacy-banner
    cat > "$banner" <<'BANNER'
AUTHORIZED USE ONLY

This computer system is for the use of authorized users only.
Activity on this system may be monitored, recorded, and audited.
By logging in, you consent to such monitoring and acknowledge
that you have no expectation of privacy for activity on this system.
Unauthorized access or use is prohibited and may result in
disciplinary action and civil or criminal penalties.
If you are not an authorized user, disconnect now.
BANNER
fi
[[ $(wc -c < "$banner") -eq 442 && $(sha256sum "$banner" | cut -d ' ' -f1) == c49bb41e9d3fc925cbf44c7914d895e4c9c50a6e956cd3603cd57c9190344d7e ]] || { echo 'Approved banner size or SHA-256 mismatch.' >&2; exit 1; }
# Keep the approved combined-g fixture separate from the package-derived
# precondition. Extract only the known archive member into our private directory.
old_banner=
if [[ -n $from && -n $repo ]]; then
    if ! rpm -qlp "${oldrpms[0]}" > "$work/old-rpm-files"; then
        echo 'Unable to list the old RPM files.' >&2
        exit 1
    fi
    if grep -Fxq '/usr/share/avalonos/banner.txt' "$work/old-rpm-files"; then
        mkdir "$work/extract"
        if ! (cd "$work/extract" && rpm2cpio "${oldrpms[0]}" | cpio -id --quiet './usr/share/avalonos/banner.txt'); then
            echo 'Unable to extract the old RPM banner.' >&2
            exit 1
        fi
        old_banner=$work/extract/usr/share/avalonos/banner.txt
        [[ -f $old_banner && ! -L $old_banner && -s $old_banner ]] || {
            echo 'The old RPM does not contain a nonempty regular banner file.' >&2
            exit 1
        }
    else
        status=$?
        if (( status != 1 )); then
            echo 'Unable to inspect the old RPM file list.' >&2
            exit 1
        fi
        printf 'skip: %s ships no legacy banner; nothing to clean (released 0.2.0-4); fixture cases cover cleanup\n' "${oldrpms[0]##*/}"
    fi
fi
printf '%s\n' '\S' 'Kernel \r on \m (\l)' '' > "$work/issue"
printf '%s\n' '\S' 'Kernel \r on \m (\l)' > "$work/issue.net"
ok=0 fail=0
record() { if "$@"; then echo "ok: $label"; ((ok+=1)); else echo "FAIL: $label" >&2; ((fail+=1)); fi; }
links() { [[ -L /etc/issue && $(readlink /etc/issue) == "$issue_link" && -L /etc/issue.net && $(readlink /etc/issue.net) == "$net_link" ]]; }
[[ -L /etc/issue && -L /etc/issue.net && $(readlink -f /etc/issue) == /usr/lib/issue && $(readlink -f /etc/issue.net) == /usr/lib/issue.net ]] || { echo 'Expected Fedora issue symlinks to /usr/lib; refusing to alter them.' >&2; exit 1; }
issue_link=$(readlink /etc/issue); net_link=$(readlink /etc/issue.net)
defaults() { cmp -s "$work/issue" /usr/lib/issue && cmp -s "$work/issue.net" /usr/lib/issue.net && { [[ ! -e /etc/motd ]] || [[ ! -s /etc/motd ]]; } && links; }
set_defaults() { cp "$work/issue" /usr/lib/issue; cp "$work/issue.net" /usr/lib/issue.net; : > /etc/motd; }
old_install() { cp -f "$banner" /etc/issue && cp -f "$banner" /etc/issue.net && cp -f "$banner" /etc/motd; }
check_old() { [[ -n $old_banner ]] && cmp -s "$old_banner" /etc/issue && cmp -s "$old_banner" /etc/issue.net && cmp -s "$old_banner" /etc/motd && links; }
cleanup_test() { old_install && "$helper" && defaults; }
admin_test() { printf 'admin issue\n' > /usr/lib/issue; printf 'admin net\n' > /usr/lib/issue.net; printf 'admin motd\n' > /etc/motd; "$helper" && [[ $(cat /usr/lib/issue) == 'admin issue' && $(cat /usr/lib/issue.net) == 'admin net' && $(cat /etc/motd) == 'admin motd' ]] && links; }
unchanged_test() { cp -a /usr/lib/issue "$work/before-issue"; cp -a /usr/lib/issue.net "$work/before-net"; cp -a /etc/motd "$work/before-motd"; "$helper" && cmp -s "$work/before-issue" /usr/lib/issue && cmp -s "$work/before-net" /usr/lib/issue.net && cmp -s "$work/before-motd" /etc/motd && links; }
combined_test() { set_defaults; cat "$banner" >> /usr/lib/issue; cat "$banner" >> /usr/lib/issue.net; "$helper" && defaults; }
missing_test() { set_defaults; rm -f /etc/motd; "$helper" && [[ ! -e /etc/motd && ! -L /etc/motd ]] && defaults; }
# P-I53-011: /etc/issue pointing at an unexpected file that holds the exact
# banner must be left alone (content and link), and the real referent too.
odd_target_test() {
    local odd=/etc/avalonos-gate-odd-target rc=0
    set_defaults; cp -f "$banner" "$odd"
    ln -sfn "$odd" /etc/issue
    "$helper" || rc=1
    cmp -s "$banner" "$odd" && [[ $(readlink /etc/issue) == "$odd" ]] || rc=1
    ln -sfn "$issue_link" /etc/issue; rm -f -- "$odd"
    (( rc == 0 )) && defaults
}
label='combined-g cleanup'; record cleanup_test
label='admin edits preserved and helper exits zero'; record admin_test
set_defaults
label='clean defaults unchanged'; record unchanged_test
label='second run unchanged'; record unchanged_test
label='default plus banner restored'; record combined_test
label='missing motd remains absent'; record missing_test
label='unexpected symlink target left alone (P-I53)'; record odd_target_test
set_defaults
if [[ -n $from && -n $repo ]]; then
    # Exercise the helper against the exact old RPM content independently of
    # the upgrade, so an unrecognised released banner cannot pass unnoticed.
    rpm_banner_cleanup_test() {
        cp -f "$old_banner" /etc/issue && cp -f "$old_banner" /etc/issue.net &&
            cp -f "$old_banner" /etc/motd && "$helper" && defaults
    }
    if [[ -n $old_banner ]]; then
        label='old RPM banner cleanup'; record rpm_banner_cleanup_test
        set_defaults
    fi
    # Resolve paths before passing file URLs to dnf; never enable another repo.
    from=$(cd "$from" && pwd); repo=$(cd "$repo" && pwd)
    label='install old banner build and verify legacy banner'
    # Keep Fedora repos for Requires (audit, aide, ...). Only take AvalonOS
    # packages from the labeled freeze repo; never mix 0.2.0-4 freezes.
    rpm_old() {
        dnf -y --setopt=fedora-cisco-openh264.enabled=0 --setopt=combined-g.gpgcheck=0 \
            --repofrompath="combined-g,file://$from" --enablerepo=combined-g \
            install "${oldrpms[0]}" avalonos-greeter avalonos-branding avalonos-firstboot > "$work/dnf-old.log" 2>&1 && { if [[ -n $old_banner ]]; then check_old; else defaults; fi; } || { echo "old banner install or assertion failed; dnf output:" >&2; tail -n 40 "$work/dnf-old.log" >&2; return 1; }
    }
    if [[ -n $old_banner ]]; then record rpm_old; fi
    label='upgrade to this build and verify cleanup'
    # Works for a higher NVR (0.3.0-1 over 0.2.0-4) and for the same NVR
    # (dnf reinstalls if requested by the installed package state). Exactly one RPM per package.
    rpm_new() {
        local rpms=() r p
        for p in cis greeter branding firstboot rs autotyper scap-l2; do
            mapfile -t r < <(find "$repo" -maxdepth 1 -type f -name "avalonos-$p-[0-9]*.*.rpm")
            (( ${#r[@]} == 1 )) || { echo "need exactly one avalonos-$p RPM in $repo" >&2; return 1; }
            rpms+=("${r[0]}")
        done
        dnf -y --setopt=fedora-cisco-openh264.enabled=0 install "${rpms[@]}" && defaults
    }
    if [[ -n $old_banner ]]; then
        record rpm_new
    else
        released_upgrade_test() {
            rpm_old && rpm_new && /usr/libexec/avalonos/cis-remove-legacy-banner && defaults
        }
        label='released 0.2.0-4 -> this build keeps Fedora defaults'; record released_upgrade_test
    fi
    helper=/usr/libexec/avalonos/cis-remove-legacy-banner
    label='packaged helper preserves admin edits (simulated upgrade)'
    old_install
    record admin_test
    set_defaults
    label='packaged helper second run unchanged'
    record unchanged_test
else
    echo 'SKIP: RPM upgrade requires both --from-repo (old banner build) and --repo (this build).'
fi
printf 'banner-cleanup-gate: %s ok, %s failed\n' "$ok" "$fail"
(( fail == 0 )) || exit 1
if [[ -n $from && -n $repo ]]; then
    echo 'PASS: banner cleanup gate (fixtures and packaged %posttrans upgrade path)'
else
    # P-I55-011: say plainly that the packaged scriptlet was not exercised.
    echo 'PASS (FIXTURES ONLY): banner cleanup gate; packaged %posttrans not exercised (no --from-repo)'
fi
