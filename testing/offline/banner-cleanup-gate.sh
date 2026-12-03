#!/usr/bin/env bash
# Exercise the cleanup in a disposable Fedora 44 container. The EXIT trap
# restores the original files and symlinks even when a test or dnf fails.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
from=; repo=
usage() { echo "usage: $0 [--from-repo COMBINED_G_REPO] [--repo COMBINED_I_REPO]" >&2; exit 2; }
while (( $# )); do
    case $1 in
        --from-repo) (( $# >= 2 )) || usage; [[ -z $from && -d $2 ]] || usage; from=$2; shift 2 ;;
        --repo) (( $# >= 2 )) || usage; [[ -z $repo && -d $2 ]] || usage; repo=$2; shift 2 ;;
        *) usage ;;
    esac
done
printf 'from-repo (combined-g 0.2.0-4): %s; repo (combined-i 0.2.0-4): %s\n' "${from:-(none)}" "${repo:-(none)}"
(( EUID == 0 )) || { echo 'Run as root in a disposable Fedora 44 container.' >&2; exit 1; }
[[ -f /etc/fedora-release && $(rpm -E %fedora) == 44 && ( -e /.dockerenv || -e /run/.containerenv ) ]] || { echo 'A disposable Fedora 44 container is required.' >&2; exit 1; }
helper=$root/overlay/usr/libexec/avalonos/cis-remove-legacy-banner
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
banner=${AVALONOS_LEGACY_BANNER_FILE:-}
if [[ -z $banner && -n $from ]]; then
    mapfile -t oldrpms < <(find "$from" -type f -name 'avalonos-cis-0.2.0-4*.rpm')
    if (( ${#oldrpms[@]} == 1 )); then
        mkdir "$work/extract"
        (cd "$work/extract" && rpm2cpio "${oldrpms[0]}" | cpio -id --quiet './usr/share/avalonos/banner.txt')
        banner=$work/extract/usr/share/avalonos/banner.txt
    fi
fi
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
check_old() { cmp -s "$banner" /etc/issue && cmp -s "$banner" /etc/issue.net && cmp -s "$banner" /etc/motd && links; }
cleanup_test() { old_install && "$helper" && defaults; }
admin_test() { printf 'admin issue\n' > /usr/lib/issue; printf 'admin net\n' > /usr/lib/issue.net; printf 'admin motd\n' > /etc/motd; "$helper" && [[ $(cat /usr/lib/issue) == 'admin issue' && $(cat /usr/lib/issue.net) == 'admin net' && $(cat /etc/motd) == 'admin motd' ]] && links; }
unchanged_test() { cp -a /usr/lib/issue "$work/before-issue"; cp -a /usr/lib/issue.net "$work/before-net"; cp -a /etc/motd "$work/before-motd"; "$helper" && cmp -s "$work/before-issue" /usr/lib/issue && cmp -s "$work/before-net" /usr/lib/issue.net && cmp -s "$work/before-motd" /etc/motd && links; }
combined_test() { set_defaults; cat "$banner" >> /usr/lib/issue; cat "$banner" >> /usr/lib/issue.net; "$helper" && defaults; }
missing_test() { set_defaults; rm -f /etc/motd; "$helper" && [[ ! -e /etc/motd && ! -L /etc/motd ]] && defaults; }
label='combined-g cleanup'; record cleanup_test
label='admin edits preserved and helper exits zero'; record admin_test
set_defaults
label='clean defaults unchanged'; record unchanged_test
label='second run unchanged'; record unchanged_test
label='default plus banner restored'; record combined_test
label='missing motd remains absent'; record missing_test
if [[ -n $from && -n $repo ]]; then
    # Resolve paths before passing file URLs to dnf; never enable another repo.
    from=$(cd "$from" && pwd); repo=$(cd "$repo" && pwd)
    label='install combined-g and verify legacy banner'
    # Keep Fedora repos for Requires (audit, aide, ...). Only take AvalonOS
    # packages from the labeled freeze repo; never mix 0.2.0-4 freezes.
    rpm_old() {
        dnf -y --setopt=fedora-cisco-openh264.enabled=0 --setopt=combined-g.gpgcheck=0 \
            --repofrompath="combined-g,file://$from" --enablerepo=combined-g \
            install avalonos-cis avalonos-greeter avalonos-branding avalonos-firstboot && check_old
    }
    record rpm_old
    label='replace with combined-i and verify cleanup'
    # Same NVR (0.2.0-4): dnf may no-op, so replacepkgs via rpm on the i RPMs only.
    rpm_new() {
        local rpms=("$repo"/avalonos-{cis,greeter,branding,firstboot}-0.2.0-4.fc44.noarch.rpm) r
        for r in "${rpms[@]}"; do [[ -f $r ]] || { echo "missing $r" >&2; return 1; }; done
        rpm -Uvh --replacepkgs --replacefiles "${rpms[@]}" && defaults
    }
    record rpm_new
    helper=/usr/libexec/avalonos/cis-remove-legacy-banner
    label='packaged helper preserves admin edits (simulated upgrade)'
    old_install
    record admin_test
    set_defaults
    label='packaged helper second run unchanged'
    record unchanged_test
else
    echo 'SKIP: RPM upgrade requires both --from-repo (combined-g) and --repo (combined-i).'
fi
printf 'banner-cleanup-gate: %s ok, %s failed\n' "$ok" "$fail"
(( fail == 0 )) || exit 1
echo 'PASS: banner cleanup gate'
