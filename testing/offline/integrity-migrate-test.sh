#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
root=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
unit="$root/packaging/integrity/systemd/avalonos-integrity-migrate.service"
verify="$root/packaging/integrity/systemd/avalonos-hardening-verify.service"
spec="$root/packaging/rpm/avalonos.spec"
preset="$root/packaging/rpm/80-avalonos-integrity.preset"
for line in \
    'Description=AvalonOS one-time 0.3.x upgrade integrity migration' \
    'DefaultDependencies=no' \
    'After=local-fs.target systemd-tmpfiles-setup.service avalonos-audit-refresh.service' \
    'Before=avalonos-hardening-verify.service systemd-user-sessions.service getty.target greetd.service display-manager.service' \
    'ConditionPathExists=/var/lib/avalonos/integrity-migrate' \
    'Type=oneshot' 'RemainAfterExit=yes' 'TimeoutStartSec=300' \
    'WantedBy=sysinit.target'; do
    grep -Fxq "$line" "$unit"
done
! grep -q '^OnFailure=' "$unit"
expected=$(printf '%s\n' 'ExecStart=/usr/libexec/avalonos/hardening-verify --scan-gate' 'ExecStart=/usr/libexec/avalonos/boot-baseline init' 'ExecStart=/usr/libexec/avalonos/hardening-verify --write-marker' 'ExecStart=/usr/bin/rm -f /var/lib/avalonos/integrity-migrate')
[[ $(grep '^ExecStart=' "$unit") == "$expected" ]]
grep '^After=' "$verify" | grep -qw 'avalonos-integrity-migrate.service'
grep -Fxq 'enable avalonos-integrity-migrate.service' "$preset"
grep -Fq '%{_unitdir}/avalonos-integrity-migrate.service' "$spec"
grep '^systemctl preset ' "$spec" | grep -qw 'avalonos-integrity-migrate.service'
# Follow both After and inverse Before edges through shipped units and drop-ins.
python3 - "$root/packaging/integrity/systemd" <<'PY'
import pathlib, sys
base = pathlib.Path(sys.argv[1]); edges = {}
for path in base.rglob('*'):
    if not path.is_file() or not (path.name.endswith('.service') or path.name.endswith('.conf')):
        continue
    name = path.name if path.name.endswith('.service') else path.parent.name.removesuffix('.d')
    for line in path.read_text().splitlines():
        if line.startswith('After='):
            edges.setdefault(name, set()).update(line[6:].split())
        elif line.startswith('Before='):
            for target in line[7:].split(): edges.setdefault(target, set()).add(name)
seen = set(); pending = ['avalonos-hardening-verify.service']
while pending:
    name = pending.pop()
    if name in seen: continue
    seen.add(name); pending.extend(edges.get(name, ()))
assert not seen.intersection({'avalonos-firstboot-user.service', 'avalonos-boot-baseline-init.service'}), seen
PY
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
awk '/^%posttrans integrity$/{on=1; next} on && /^%/{exit} on{print}' "$spec" > "$tmp/body"
[[ -s $tmp/body ]]
for condition in 'user-ready' 'hardening.ok' 'boot-baseline.v1' '[ -d /var/lib/avalonos ]' '[ ! -L /var/lib/avalonos ]' '[ ! -L /var/lib/avalonos/integrity-migrate ]'; do
    grep -Fq "$condition" "$tmp/body"
done
# Substitute only in the test copy; quote the variable for paths containing spaces.
sed 's|/var/lib/avalonos|"${TEST_STATE}"|g' "$tmp/body" > "$tmp/test-body"
export TEST_STATE="$tmp/state"
mkdir "$TEST_STATE"
touch "$TEST_STATE/user-ready"
bash "$tmp/test-body"
[[ -f $TEST_STATE/integrity-migrate && ! -L $TEST_STATE/integrity-migrate ]]
[[ $(python3 -c 'import os,stat,sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "$TEST_STATE/integrity-migrate") == 0o600 ]]
rm "$TEST_STATE/integrity-migrate"
# A planted content-valid 0644 marker prevents the posttrans stamp; recovery
# must therefore repair this case even without a migration stamp.
printf 'avalonos-hardening v1\ncreated=1\n' > "$TEST_STATE/hardening.ok"
chmod 0644 "$TEST_STATE/hardening.ok"
bash "$tmp/test-body"
[[ ! -e $TEST_STATE/integrity-migrate ]]
rm "$TEST_STATE/hardening.ok"
touch "$tmp/target"
ln -s "$tmp/target" "$TEST_STATE/integrity-migrate"
bash "$tmp/test-body" 2> "$tmp/error"
grep -q 'unsafe migration stamp' "$tmp/error"
[[ -L $TEST_STATE/integrity-migrate && ! -s $tmp/target ]]
echo 'integrity migration tests passed'
