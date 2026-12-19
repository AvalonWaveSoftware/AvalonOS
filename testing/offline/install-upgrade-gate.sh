#!/usr/bin/env bash
# Exercise packaged fresh-install and upgrade login gates in Fedora 44.
# Run on the host with podman; this gate creates Fedora containers.
# A packaged kernel and fixture BLS, initramfs and grubenv stand in for /boot
# in a container; real boot integrity and login still require VM boot tests.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
ok=0 failed=0
containers=()
work=
cleanup() {
    local c
    for c in ${containers[@]+"${containers[@]}"}; do podman rm -f "$c" >/dev/null 2>&1 || true; done
    if [[ -n $work ]]; then rm -rf -- "$work" || true; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
record() {
    local label=$1
    shift
    if "$@"; then printf 'ok: %s\n' "$label"; ((ok+=1))
    else printf 'FAIL: %s\n' "$label" >&2; ((failed+=1)); fi
}
finish() {
    printf 'install-upgrade-gate: %s ok, %s failed\n' "$ok" "$failed"
    (( failed == 0 ))
}
if (( $# < 2 || $# > 3 )) || [[ ! -d ${1:-} || ! -d ${2:-} ]]; then
    record 'usage: install-upgrade-gate.sh NEW_REPO PREVIOUS_REPO [SOURCE_ROOT]' false
    finish; exit 1
fi
new=$(cd "$1" && pwd -P)
old=$(cd "$2" && pwd -P)
root=${3:-$(cd "$(dirname "$0")/../.." && pwd -P)}
if [[ ! -d $root ]]; then record 'source root exists' false; finish; exit 1; fi
root=$(cd "$root" && pwd -P)
if [[ $new == *','* || $old == *','* || $root == *','* ]]; then
    record 'mount paths contain no commas' false; finish; exit 1
fi
case "${AVALONOS_GATE_ALLOW_TAG:-0}" in
    0|1) ;;
    *) record 'AVALONOS_GATE_ALLOW_TAG must be 0 or 1' false; finish; exit 1 ;;
esac
digest_file="$root/testing/offline/fixtures/fedora44.digest"
if [[ ! -f $digest_file || -L $digest_file || ! -r $digest_file ]]; then
    record 'fedora44 digest fixture exists' false; finish; exit 1
fi
FEDORA44_DIGEST=
if ! IFS= read -r FEDORA44_DIGEST < "$digest_file" && [[ -z $FEDORA44_DIGEST ]]; then
    record 'read fedora44 digest fixture' false; finish; exit 1
fi
if [[ -n $(awk 'NR > 1 && $0 != "" { print; exit 0 }' "$digest_file") ]]; then
    record 'fedora44 digest fixture has a single line' false; finish; exit 1
fi
if [[ $FEDORA44_DIGEST == 'sha256:REPLACE_BY_ARCHITECT' ]]; then
    if [[ ${AVALONOS_GATE_ALLOW_TAG:-0} == 1 ]]; then
        printf 'WARNING: %s has placeholder digest; allowing mutable tag registry.fedoraproject.org/fedora:44 (AVALONOS_GATE_ALLOW_TAG=1)\n' "$digest_file" >&2
        fedora44_image='registry.fedoraproject.org/fedora:44'
    else
        printf 'ERROR: %s still has placeholder digest (pin a sha256 digest, or set AVALONOS_GATE_ALLOW_TAG=1 for local dev)\n' "$digest_file" >&2
        record 'fedora44 image digest pinned' false; finish; exit 1
    fi
elif [[ $FEDORA44_DIGEST =~ ^sha256:[0-9a-f]{64}$ ]]; then
    fedora44_image="registry.fedoraproject.org/fedora:44@${FEDORA44_DIGEST}"
else
    printf 'ERROR: invalid digest in %s (expected sha256:<64 lowercase hex>)\n' "$digest_file" >&2
    record 'fedora44 image digest valid' false; finish; exit 1
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/install-upgrade-gate.XXXXXXXX")
work=$(cd "$work" && pwd -P)
if [[ $work == *','* ]]; then
    record 'work mount path contains no commas' false; finish; exit 1
fi
# Extract only the two marker commands, and require exactly one of each in
# the final post section. Preserve the commands exactly as written.
extract_marker() {
    awk '
        /^%post([[:space:]]|$)/ { block=""; inpost=1; next }
        /^%end([[:space:]]|$)/ { if (inpost) last=block; inpost=0; next }
        inpost { block=block $0 "\n" }
        END {
            n=split(last, lines, "\n"); a=0; b=0
            for (i=1; i<=n; i++) {
                if (lines[i] == "install -d -m 0700 /var/lib/avalonos") { a++; print lines[i] }
                if (lines[i] == "/usr/libexec/avalonos/hardening-verify --write-marker") { b++; print lines[i] }
            }
            if (a != 1 || b != 1) exit 1
        }' "$root/kickstart/AvalonOS.ks" > "$work/marker.tmp" || return 1
    mv -- "$work/marker.tmp" "$work/marker"
}
ordering() {
    python3 - "$root/packaging/integrity/systemd" <<'PY'
import pathlib, sys
from collections import defaultdict
p = pathlib.Path(sys.argv[1]); after = defaultdict(set)
for f in p.glob('*.service'):
    lines = f.read_text().splitlines()
    for dropin in sorted((p / (f.name + '.d')).glob('*.conf')):
        lines.extend(dropin.read_text().splitlines())
    for line in lines:
        if line.startswith('After='):
            after[f.name].update(line[6:].split())
        elif line.startswith('Before='):
            for other in line[7:].split(): after[other].add(f.name)
hard = 'avalonos-hardening-verify.service'
migrate = 'avalonos-integrity-migrate.service'
# Required edges must appear in the specified unit directives themselves.
def values(file, key):
    return {v for line in (p / file).read_text().splitlines()
            if line.startswith(key + '=') for v in line.split('=', 1)[1].split()}
assert migrate in values(hard, 'After')
assert {'systemd-user-sessions.service', 'greetd.service'} <= values(migrate, 'Before')
timezone_dropin = 'avalonos-firstboot-timezone.service.d/20-avalonos-gate.conf'
assert hard in values(timezone_dropin, 'Requires')
assert hard in values(timezone_dropin, 'After')
assert '/run/avalonos/hardening.verified' in values(timezone_dropin, 'ConditionPathExists')
assert {'avalonos-firstboot-timezone.service', 'avalonos-firstboot-user.service'} <= values(
    'avalonos-hardening-recovery.service', 'Conflicts')
seen = set(); todo = list(after[hard])
while todo:
    x = todo.pop()
    if x in seen: continue
    seen.add(x); todo.extend(after[x] - seen)
assert not seen.intersection({'avalonos-firstboot-user.service', 'avalonos-boot-baseline-init.service', hard})
PY
}
extract_unit() {
    awk '/^ExecStart=/ { print substr($0, 11); n++ } END { if (!n) exit 1 }' \
        "$root/packaging/integrity/systemd/avalonos-integrity-migrate.service" > "$work/exec.tmp" || return 1
    mv -- "$work/exec.tmp" "$work/exec"
}
record 'systemd ordering and cycle guard' ordering
record 'extract final kickstart marker commands' extract_marker
# record always succeeds; explicitly require usable extracts before containers.
if [[ ! -s $work/marker ]]; then finish; exit 1; fi
record 'extract migration ExecStart lines' extract_unit
if [[ ! -s $work/exec ]]; then finish; exit 1; fi
start_container() {
    local id
    id=$(podman create --security-opt label=disable \
        --mount "type=bind,src=$new,dst=/gate-new,ro=true" \
        --mount "type=bind,src=$old,dst=/gate-old,ro=true" \
        --mount "type=bind,src=$work,dst=/gate-input,ro=true" \
        "$fedora44_image" /usr/bin/sleep infinity) || return 1
    containers+=("$id")
    podman start "$id" >/dev/null
}
inside() { local id=$1; shift; podman exec "$id" "$@"; }
install_rpms() {
    local id=$1 dir=$2
    inside "$id" /usr/bin/bash -c '
        set -euo pipefail
        /usr/bin/sed -i "/^\[fedora-cisco-openh264\]/,/^\[/ s/^enabled[[:space:]]*=.*/enabled=1/" /etc/yum.repos.d/fedora-cisco-openh264.repo
        shopt -s nullglob
        rpms=("$1"/*.rpm)
        ((${#rpms[@]} > 0))
        /usr/bin/dnf -y --setopt=install_weak_deps=False --exclude=openh264 install "${rpms[@]}"
    ' bash "$dir"
}
install_with_log() {
    local id=$1 dir=$2 rc=0
    install_rpms "$id" "$dir" >"$work/install.log" 2>&1 || rc=$?
    if (( rc != 0 )); then
        printf "Install command output (last 80 lines):\n" >&2
        tail -n 80 "$work/install.log" >&2 || return 1
        return "$rc"
    fi
}
repo_enabled() {
    local output
    output=$(inside "$1" /usr/bin/dnf5 repo list --enabled) || return 1
    printf "%s\n" "$output" | /usr/bin/grep -Eq "^fedora-cisco-openh264[[:space:]]"
}
fixture() {
    inside "$1" /usr/bin/bash -c '
        set -euo pipefail
        if ! /usr/bin/rpm -q kernel-core grubby >/dev/null 2>&1; then
            /usr/bin/dnf -y --disablerepo=fedora-cisco-openh264 install kernel-core grubby || exit 1
        fi
        shopt -s nullglob
        modules=(/lib/modules/*/)
        ((${#modules[@]} == 1)) || exit 1
        kver=${modules[0]%/}
        kver=${kver##*/}
        [[ $kver =~ ^[A-Za-z0-9._+-]+$ ]] || exit 1
        /usr/bin/install -d /boot/loader/entries /boot/grub2 || exit 1
        /usr/bin/cp -- "/lib/modules/$kver/vmlinuz" "/boot/vmlinuz-$kver" || exit 1
        printf "container initramfs\n" > "/boot/initramfs-$kver.img" || exit 1
        printf "title AvalonOS gate\nversion %s\nlinux /boot/vmlinuz-%s\ninitrd /boot/initramfs-%s.img\noptions ro\n" "$kver" "$kver" "$kver" > /boot/loader/entries/gate.conf || exit 1
        printf "saved_entry=gate\n" > /boot/grub2/grubenv || exit 1
        /usr/sbin/grubby --set-default "/boot/vmlinuz-$kver" || exit 1
        default=$(/usr/sbin/grubby --default-kernel) || exit 1
        [[ $default == "/boot/vmlinuz-$kver" ]] || exit 1
    '
}
rpmfusion_repos() {
    inside "$1" /usr/bin/bash -c '
        set -euo pipefail
        for kind in free nonfree; do
            for suffix in "" -updates; do
                id="rpmfusion-$kind$suffix"
                repo="$kind-fedora"
                if [[ -n $suffix ]]; then repo="$kind-fedora-updates-released"; fi
                /usr/bin/cat > "/etc/yum.repos.d/$id.repo" <<EOF
[$id]
name=RPM Fusion $kind$suffix
metalink=https://mirrors.rpmfusion.org/metalink?repo=$repo-\$releasever&arch=\$basearch
enabled=1
metadata_expire=14d
type=rpm-md
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-$kind-fedora-\$releasever
EOF
            done
        done
    '
}
scan() {
    local rc=0
    inside "$1" /usr/libexec/avalonos/dnf-config-scan || rc=$?
    (( rc == 0 || rc == 1 ))
}
allowed_hardening_failure='^boot identity or time unavailable$'
# Exercise the same whole-line filter used in the container, including mixed reports.
allowed_failure_filter_test() {
    local report
    printf '%s\n' 'boot identity or time unavailable' > "$work/allowed-report"
    if grep -Ev "$allowed_hardening_failure" "$work/allowed-report" > /dev/null; then return 1; fi
    for report in \
        'rpm verification could not run' \
        'rpm verification reported an error' \
        'invalid rpm output' \
        'rpm reported a changed or missing file' \
        'rpm verification failed' \
        'another hardening failure'; do
        printf '%s\n%s\n' 'boot identity or time unavailable' "$report" > "$work/mixed-report"
        grep -Ev "$allowed_hardening_failure" "$work/mixed-report" > /dev/null || return 1
    done
}
record 'hardening failure filter rejects mixed reports' allowed_failure_filter_test
verify_hardening() {
    local id=$1
    if inside "$id" /usr/libexec/avalonos/hardening-verify; then return 0; fi
    inside "$id" /usr/bin/bash -c '
        set -euo pipefail
        f=/run/avalonos/hardening.failed
        if [[ ! -f $f || -L $f || ! -s $f ]]; then printf "missing hardening failure report\n" >&2; exit 1; fi
        /usr/bin/cat "$f"
        rc=0
        /usr/bin/grep -Eiq "dnf config scan|hardening marker|boot baseline|insecure state directory" "$f" || rc=$?
        if (( rc == 0 )); then exit 1; fi
        if (( rc != 1 )); then printf "grep error (%s) checking forbidden hardening failures\n" "$rc" >&2; exit 1; fi
        # Containers may lack a usable boot identity or time. Every report line
        # must match that limitation, so mixed reports still fail closed.
        rc=0
        /usr/bin/grep -Ev "$1" "$f" || rc=$?
        if (( rc == 0 )); then exit 1; fi
        if (( rc != 1 )); then printf "grep error (%s) checking allowed hardening failures\n" "$rc" >&2; exit 1; fi
    ' bash "$allowed_hardening_failure"
}
installed_ordering() {
    inside "$1" /usr/bin/bash -c '
        set -euo pipefail
        gate=/usr/lib/systemd/system/avalonos-firstboot-timezone.service.d/20-avalonos-gate.conf
        recovery=/usr/lib/systemd/system/avalonos-hardening-recovery.service
        [[ -f $gate && ! -L $gate && -f $recovery && ! -L $recovery ]]
        for item in Requires After; do
            /usr/bin/awk -v key="$item" '\''index($0, key "=") == 1 { sub(/^[^=]*=/, ""); for (i=1; i<=NF; i++) if ($i == "avalonos-hardening-verify.service") found=1 } END { exit !found }'\'' "$gate"
        done
        /usr/bin/grep -Fxq "ConditionPathExists=/run/avalonos/hardening.verified" "$gate"
        for service in avalonos-firstboot-timezone.service avalonos-firstboot-user.service; do
            /usr/bin/awk -v service="$service" '\''/^Conflicts=/ { sub(/^Conflicts=/, ""); for (i=1; i<=NF; i++) if ($i == service) found=1 } END { exit !found }'\'' "$recovery"
        done
    '
}
state_check() {
    inside "$1" /usr/bin/bash -c '
        set -euo pipefail
        d=/var/lib/avalonos
        [[ -d $d && ! -L $d && $(/usr/bin/stat -c %a "$d") == 700 ]]
        [[ -f $d/hardening.ok && ! -L $d/hardening.ok && -s $d/hardening.ok && $(/usr/bin/stat -c %a "$d/hardening.ok") == 600 ]]
        [[ -f $d/boot-baseline.v1 && ! -L $d/boot-baseline.v1 ]]
    '
}
run_path() {
    local path=$1 id line n=0
    local -a argv
    if ! start_container; then record "$path container start" false; return; fi
    id=${containers[${#containers[@]}-1]}
    record "$path container start" true
    if ! fixture "$id"; then record "$path boot fixture" false; return; fi
    record "$path boot fixture" true
    if [[ $path == fresh ]]; then
        if ! install_with_log "$id" /gate-new; then record "$path RPM install" false; return; fi
        record "$path RPM install" true
        if ! inside "$id" /usr/bin/bash -euo pipefail /gate-input/marker; then record "$path kickstart marker" false; return; fi
        record "$path kickstart marker" true
    else
        if ! install_with_log "$id" /gate-old; then record "$path previous RPM install" false; return; fi
        record "$path previous RPM install" true
        if ! inside "$id" /usr/bin/bash -c '/usr/bin/install -d -m 0755 /var/lib/avalonos && /usr/bin/chmod 0755 /var/lib/avalonos && /usr/bin/touch /var/lib/avalonos/user-ready'; then record "$path old state" false; return; fi
        record "$path old state" true
        if ! install_with_log "$id" /gate-new; then record "$path RPM upgrade" false; return; fi
        record "$path RPM upgrade" true
        if ! inside "$id" /usr/bin/bash -c 'f=/var/lib/avalonos/integrity-migrate; [[ -f $f && ! -L $f && $(/usr/bin/stat -c %a "$f") == 600 ]]'; then record "$path migration stamp" false; return; fi
        record "$path migration stamp" true
    fi
    record "$path openh264 repo stays enabled" repo_enabled "$id"
    if ! rpmfusion_repos "$id"; then record "$path rpmfusion repo files present" false; return; fi
    record "$path rpmfusion repo files present" true
    if [[ $path == upgrade ]]; then
        while IFS= read -r line; do
            ((n+=1))
            # ExecStart is a systemd argv, not a shell program. Reject shell
            # syntax and systemd modifiers rather than interpreting them.
            if [[ ! $line =~ ^/[a-zA-Z0-9_./-]+([[:space:]]+[a-zA-Z0-9_./=-]+)*$ ]]; then record "$path ExecStart $n syntax" false; return; fi
            if ! read -r -a argv <<< "$line"; then record "$path ExecStart $n parse" false; return; fi
            if ! inside "$id" "${argv[@]}"; then record "$path ExecStart $n" false; return; fi
            record "$path ExecStart $n" true
        done < "$work/exec"
        record "$path stamp removed" inside "$id" /usr/bin/test ! -e /var/lib/avalonos/integrity-migrate
    else
        record "$path dnf scan" scan "$id"
        if ! inside "$id" /usr/bin/bash -c '/usr/bin/install -d -m 0700 /var/lib/avalonos && /usr/bin/touch /var/lib/avalonos/user-ready'; then record "$path user-ready (first-boot setup)" false; return; fi
        record "$path user-ready (first-boot setup)" true
        if ! inside "$id" /usr/libexec/avalonos/boot-baseline init; then record "$path boot baseline init" false; return; fi
        record "$path boot baseline init" true
    fi
    record "$path installed timezone gate and recovery conflicts" installed_ordering "$id"
    record "$path state and marker" state_check "$id"
    record "$path boot baseline verify" inside "$id" /usr/libexec/avalonos/boot-baseline verify
    record "$path hardening checks" verify_hardening "$id"
}
run_path fresh
run_path upgrade
finish
