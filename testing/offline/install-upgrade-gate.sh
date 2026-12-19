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
# Reuse the same section-aware graph check on source and installed units.
cat > "$work/ordering.py" <<'PY_ORDER'
import pathlib
import sys
from collections import defaultdict

roots = [pathlib.Path(arg) for arg in sys.argv[1:]]
after = defaultdict(set)

def values(path, section, key, honor_reset=True):
    found = []
    active = False
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('[') and line.endswith(']'):
            active = line[1:-1] == section
        elif active and '=' in line:
            name, value = line.split('=', 1)
            if name.strip() == key:
                if not value.strip() and honor_reset:
                    found.clear()
                elif value.strip():
                    found.extend(value.split())
    return set(found)

def required(relative, section, key, expected):
    matches = [root / relative for root in roots if (root / relative).is_file()]
    assert matches, f'missing {relative}'
    assert any(set(expected) <= values(path, section, key) for path in matches), (relative, key, expected)

hard = 'avalonos-hardening-verify.service'
migrate = 'avalonos-integrity-migrate.service'
required(hard, 'Unit', 'After', [migrate])
required(migrate, 'Unit', 'Before', ['systemd-user-sessions.service', 'greetd.service'])
for service in ('avalonos-firstboot-timezone.service', 'avalonos-firstboot-user.service',
                'systemd-user-sessions.service'):
    gate = service + '.d/20-avalonos-gate.conf'
    required(gate, 'Unit', 'ConditionPathExists', ['/run/avalonos/hardening.verified'])
required('avalonos-firstboot-timezone.service.d/20-avalonos-gate.conf', 'Unit', 'Requires', [hard])
required('avalonos-firstboot-timezone.service.d/20-avalonos-gate.conf', 'Unit', 'After', [hard])
recovery = 'avalonos-hardening-recovery.service'
firstboot = ['avalonos-firstboot-timezone.service', 'avalonos-firstboot-user.service']
required(recovery, 'Unit', 'Conflicts', firstboot)
required(recovery, 'Unit', 'After', [hard, 'getty@tty1.service', 'plymouth-quit-wait.service'] + firstboot)
def initrd_only(unit):
    return unit.startswith(('dracut-', 'initrd', 'breakpoint-')) or '@.' in unit

unit_types = {'.service', '.socket', '.target', '.mount', '.automount',
              '.swap', '.timer', '.path', '.slice', '.scope', '.device'}
unit_files = []
for root in roots:
    files = [path for path in root.iterdir() if path.is_file() and path.suffix in unit_types]
    files += [path for path in root.glob('*.d/*.conf')
              if pathlib.Path(path.parent.name[:-2]).suffix in unit_types]
    for path in files:
        unit = path.parent.name[:-2] if path.parent.name.endswith('.d') else path.name
        unit_files.append((unit, path))

excluded = {unit for unit, path in unit_files
            if initrd_only(unit) or '/etc/initrd-release' in values(
                path, 'Unit', 'ConditionPathExists', honor_reset=False)}

def excluded_unit(unit):
    return initrd_only(unit) or unit in excluded

for unit, path in unit_files:
    if excluded_unit(unit):
        continue
    after[unit].update(other for other in values(path, 'Unit', 'After') if not excluded_unit(other))
    for other in values(path, 'Unit', 'Before'):
        if not excluded_unit(other):
            after[other].add(unit)

# Iterative depth-first search checks every component, including external nodes.
state = {}
for start in list(after):
    if state.get(start):
        continue
    state[start] = 1
    path = [start]
    stack = [iter(after.get(start, ()))]
    while stack:
        node = next(stack[-1], None)
        if node is None:
            node = path.pop()
            stack.pop()
            state[node] = 2
        elif state.get(node) == 1:
            cycle = path[path.index(node):] + [node]
            raise AssertionError(f"ordering cycle: {' -> '.join(cycle)}")
        elif not state.get(node):
            state[node] = 1
            path.append(node)
            stack.append(iter(after.get(node, ())))
PY_ORDER
ordering() {
    python3 "$work/ordering.py" "$root/packaging/integrity/systemd" \
        "$root/overlay/usr/lib/systemd/system"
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
    local id=$1 dir=$2 operation=${3:-install}
    inside "$id" /usr/bin/bash -c '
        set -euo pipefail
        /usr/bin/sed -i "/^\[fedora-cisco-openh264\]/,/^\[/ s/^enabled[[:space:]]*=.*/enabled=1/" /etc/yum.repos.d/fedora-cisco-openh264.repo
        shopt -s nullglob
        rpms=("$1"/*.rpm)
        ((${#rpms[@]} > 0))
        /usr/bin/dnf -y --setopt=install_weak_deps=False --exclude=openh264 "$2" "${rpms[@]}"
    ' bash "$dir" "$operation"
}
install_with_log() {
    local id=$1 dir=$2 operation=${3:-install} rc=0
    install_rpms "$id" "$dir" "$operation" >"$work/install.log" 2>&1 || rc=$?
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
    inside "$1" /usr/bin/python3 /gate-input/ordering.py /usr/lib/systemd/system
}
# Each state is checked independently, and cleanup always restores Off.
autoupdate_states() (
    local id=$1 state reason rc=0
    local config=/etc/dnf/automatic.conf.d/50-avalonos-autoupdate.conf
    if ! inside "$id" /usr/bin/bash -c '[[ ! -e $1 && ! -L $1 ]]' bash "$config"; then
        printf 'automatic update path must initially be absent\n' >&2
        return 1
    fi
    trap 'inside "$id" /usr/bin/rm -f -- "$config" || rc=1' EXIT
    for state in off security all disallowed regular nonroot; do
        if ! inside "$id" /usr/bin/bash -c '
            set -euo pipefail
            path=$1; state=$2
            /usr/bin/install -d -m 0755 "${path%/*}"
            /usr/bin/rm -f -- "$path"
            case $state in
                off) ;;
                security|all) /usr/bin/ln -s "/usr/share/avalonos/autoupdate/$state.conf" "$path" ;;
                disallowed) /usr/bin/ln -s /etc/passwd "$path" ;;
                regular) : > "$path" ;;
                nonroot)
                    /usr/bin/ln -s /usr/share/avalonos/autoupdate/security.conf "$path"
                    /usr/bin/chown -h 1:1 "$path"
                    ;;
            esac
        ' bash "$config" "$state"; then rc=1; continue; fi
        case $state in
            off|security|all)
                inside "$id" /usr/bin/rpm -V avalonos-rs || rc=1
                verify_hardening "$id" || rc=1
                ;;
            disallowed)
                # %verify(not link) ignores the target; S_IFLNK and root:root
                # still match, so RPM intentionally accepts this symlink.
                inside "$id" /usr/bin/rpm -V avalonos-rs || rc=1
                if verify_hardening "$id"; then
                    printf 'hardening verification unexpectedly passed for %s\n' "$state" >&2; rc=1
                fi
                if ! inside "$id" /usr/bin/grep -Fq 'autoupdate link target is not allowed' /run/avalonos/hardening.failed; then
                    printf 'missing disallowed autoupdate target failure report\n' >&2; rc=1
                fi
                ;;
            regular|nonroot)
                if inside "$id" /usr/bin/rpm -V avalonos-rs; then
                    printf 'rpm verification unexpectedly passed for %s\n' "$state" >&2; rc=1
                fi
                if verify_hardening "$id"; then
                    printf 'hardening verification unexpectedly passed for %s\n' "$state" >&2; rc=1
                fi
                if [[ $state == regular ]]; then
                    reason='autoupdate config is not a symlink'
                else
                    reason='autoupdate link owner is not root'
                fi
                if ! inside "$id" /usr/bin/grep -Fq "$reason" /run/avalonos/hardening.failed; then
                    printf 'missing %s autoupdate failure report\n' "$state" >&2; rc=1
                fi
                ;;
        esac
    done
    # Explicit cleanup permits a cleanup failure to affect the function status.
    inside "$id" /usr/bin/rm -f -- "$config" || rc=1
    trap - EXIT
    return "$rc"
)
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
        if ! inside "$id" /usr/bin/bash -c '/usr/bin/install -d -m 0700 /var/lib/avalonos && /usr/bin/chmod 0700 /var/lib/avalonos && /usr/bin/touch /var/lib/avalonos/user-ready'; then record "$path old state" false; return; fi
        if [[ $path == upgrade ]]; then
            if ! inside "$id" /usr/bin/bash -euo pipefail /gate-input/marker ||
               ! inside "$id" /usr/libexec/avalonos/boot-baseline init; then
                record "$path initialize previous hardening state" false; return
            fi
            record "$path initialize previous hardening state" true
            if ! state_check "$id"; then record "$path previous state valid" false; return; fi
            record "$path previous state valid" true
        else
            if ! inside "$id" /usr/bin/bash -c '
                set -euo pipefail
                /usr/bin/rm -f -- /etc/dnf/libdnf5-plugins/actions.d/avalonos-boot-baseline.actions \
                    /var/lib/avalonos/{hardening.ok,boot-baseline.v1,boot-baseline.unreconciled,boot-baseline.log}
                for f in /etc/dnf/libdnf5-plugins/actions.d/avalonos-boot-baseline.actions \
                    /var/lib/avalonos/{hardening.ok,boot-baseline.v1,boot-baseline.unreconciled,boot-baseline.log}; do
                    [[ ! -e $f && ! -L $f ]]
                done
            '; then record "$path pre-hardening state" false; return; fi
            record "$path pre-hardening state" true
        fi
        record "$path old state" true
        if ! install_with_log "$id" /gate-new upgrade; then record "$path RPM upgrade" false; return; fi
        record "$path RPM upgrade" true
        if [[ $path == upgrade ]]; then
            if ! inside "$id" /usr/bin/bash -c '
                for f in /var/lib/avalonos/{integrity-migrate,integrity-migrate-pending,boot-baseline.unreconciled}; do
                    [[ ! -e $f && ! -L $f ]] || exit 1
                done
            '; then record "$path no migration stamp or unreconciled baseline" false; return; fi
            record "$path no migration stamp or unreconciled baseline" true
            record "$path RPM verification" inside "$id" /usr/bin/rpm -V avalonos-integrity avalonos-rs
        else
            if ! inside "$id" /usr/bin/bash -c 'f=/var/lib/avalonos/integrity-migrate; [[ -f $f && ! -L $f && $(/usr/bin/stat -c %a "$f") == 600 ]]'; then record "$path migration stamp" false; return; fi
            if ! inside "$id" /usr/bin/bash -c 'f=/var/lib/avalonos/boot-baseline.unreconciled; [[ ! -e $f && ! -L $f ]]'; then record "$path baseline reconciled" false; return; fi
            record "$path migration stamp" true
        fi
    fi
    record "$path openh264 repo stays enabled" repo_enabled "$id"
    if ! rpmfusion_repos "$id"; then record "$path rpmfusion repo files present" false; return; fi
    record "$path rpmfusion repo files present" true
    if [[ $path == migration ]]; then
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
    elif [[ $path == fresh ]]; then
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
    record "$path automatic update states" autoupdate_states "$id"
}
run_path fresh
run_path upgrade
run_path migration
finish
