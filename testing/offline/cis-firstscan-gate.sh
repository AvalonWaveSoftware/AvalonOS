#!/usr/bin/env bash
# Run only in a disposable Fedora test container as root.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
ds=/usr/share/xml/scap/ssg/ssg-avalonos-ds.xml
tailoring=/usr/share/xml/scap/ssg/avalonos-workstation-l2-tailoring.xml
script=$root/overlay/usr/libexec/avalonos/cis-firstscan
negative=0
usage() { echo "usage: $0 [--ds PATH] [--tailoring PATH] [--script PATH] [--negative-control]" >&2; exit 2; }
while (( $# )); do
    case $1 in
        --ds|--tailoring|--script)
            (( $# >= 2 )) || usage
            case $1 in --ds) ds=$2 ;; --tailoring) tailoring=$2 ;; --script) script=$2 ;; esac
            shift 2 ;;
        --negative-control) negative=1; shift ;;
        *) usage ;;
    esac
done
[[ $(id -u) == 0 ]] || { echo 'root required' >&2; exit 1; }
[[ -r $ds && -r $tailoring ]] || { echo "FAIL: SCAP content missing ($ds, $tailoring); install avalonos-scap-l2" >&2; exit 1; }
command -v oscap >/dev/null || { echo 'FAIL: oscap missing; install openscap-scanner' >&2; exit 1; }
[[ ! -e /var/lib/avalonos/cis-firstscan.done && ! -e /var/lib/avalonos/cis-firstscan ]] || { echo 'existing scan state; use a disposable container' >&2; exit 1; }
! getent passwd plantqa >/dev/null || { echo 'plantqa already exists' >&2; exit 1; }
existing=$(getent passwd 1000 || :)
if [[ -n $existing && ${existing%%:*} != scanqa ]]; then echo 'UID 1000 is already in use' >&2; exit 1; fi
if [[ -z $existing ]] && getent passwd scanqa >/dev/null; then echo 'scanqa already exists with another UID' >&2; exit 1; fi
unit=$root/overlay/usr/lib/systemd/system/avalonos-cis-firstscan@.service
trigger=$root/overlay/usr/lib/systemd/system/session-.scope.d/50-avalonos-cis-firstscan.conf
old_trigger=$root/overlay/usr/lib/systemd/system/user@.service.d/50-avalonos-cis-firstscan.conf
trigger_ok() { [[ ! -e $1 ]] && grep -qx 'Wants=avalonos-cis-firstscan@1000.service' "$trigger"; }
trigger_ok "$old_trigger" || { echo 'FAIL: CIS session trigger' >&2; exit 1; }
if grep -q -- '--remediate' "$script"; then echo 'FAIL: script uses --remediate' >&2; exit 1; fi
grep -qx 'Nice=19' "$unit"
grep -qx 'IOSchedulingClass=idle' "$unit"
tmp=$(mktemp -d)
touch "$tmp/old-trigger"
if trigger_ok "$tmp/old-trigger"; then echo "FAIL: old trigger negative control" >&2; exit 1; fi
created_scan=0
created_plant=0
issue=/etc/issue.d/avalonos-cis-firstscan-gate
[[ ! -e $issue ]] || { echo 'test issue file already exists' >&2; exit 1; }
cp -p /etc/shadow "$tmp/shadow"
cleanup() {
    rm -f "$issue"
    [[ ${report_owned:-0} == 0 ]] || rm -f "$home/AvalonOS-CIS-report.html"
    (( created_plant == 0 )) || userdel -r plantqa >/dev/null 2>&1 || :
    (( created_scan == 0 )) || userdel -r scanqa >/dev/null 2>&1 || :
    cp -p "$tmp/shadow" /etc/shadow
    rm -rf /var/lib/avalonos/cis-firstscan /var/lib/avalonos/cis-firstscan.done "$tmp"
}
trap cleanup EXIT
if [[ -z $existing ]]; then useradd -m -u 1000 scanqa; created_scan=1; fi
useradd -M plantqa
created_plant=1
home=$(getent passwd 1000 | cut -d: -f6)
# Refuse to overwrite an existing user's report.
[[ ! -e $home/AvalonOS-CIS-report.html && ! -L $home/AvalonOS-CIS-report.html ]] || { echo 'existing report; use a disposable container' >&2; exit 1; }
salt=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
plant="\$y\$j9T\$PLANTEDSALT${salt}\$PLANTEDHASH${salt}"
marker="PLANTED_ISSUE_${salt}"
# Do not place the synthetic value on a command line.
PLANT_VALUE=$plant python3 -c 'import os; p="/etc/shadow"; lines=open(p).readlines(); open(p,"w").writelines("plantqa:"+os.environ["PLANT_VALUE"]+":"+line.split(":",2)[2] if line.startswith("plantqa:") else line for line in lines)'
printf '%s\n' "$marker" > "$issue"
mkdir -p /var/lib/avalonos "$tmp/bin"
real_oscap=$(command -v oscap)
cat > "$tmp/bin/oscap" <<'WRAPPER'
#!/usr/bin/env bash
printf 'x\n' >> "$SCAN_COUNTER"
exec "$REAL_OSCAP" "$@"
WRAPPER
chmod 755 "$tmp/bin/oscap"
export PATH="$tmp/bin:$PATH" SCAN_COUNTER="$tmp/count" REAL_OSCAP="$real_oscap"
export AVALONOS_CIS_DS="$ds" AVALONOS_CIS_TAILORING="$tailoring"
cat > "$tmp/bin/loginctl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
case $1 in
    list-sessions)
        [[ ${FAKE_SESSION:-none} == none ]] || printf '1 %s scanqa seat0\n' "${FAKE_UID:-1000}"
        ;;
    show-session)
        printf 'User=%s\nClass=%s\nType=%s\nRemote=%s\nState=%s\n' \
            "${FAKE_UID:-1000}" "${FAKE_CLASS:-user}" "${FAKE_TYPE:-wayland}" \
            "${FAKE_REMOTE:-no}" "${FAKE_STATE:-active}"
        ;;
esac
STUB
chmod 755 "$tmp/bin/loginctl"
export AVALONOS_CIS_LOGINCTL="$tmp/bin/loginctl" FAKE_SESSION=none
run_scan() { "$script" "$1"; }
run_scan 1000
[[ ! -e /var/lib/avalonos/cis-firstscan.done && ! -e $tmp/count ]]
echo 'ok: no uid 1000 session: no scan, no stamp'
export FAKE_SESSION=present
for scenario in greeter manager tty remote; do
    export FAKE_UID=1000 FAKE_CLASS=user FAKE_TYPE=wayland FAKE_REMOTE=no FAKE_STATE=active
    case $scenario in
        greeter) export FAKE_UID=42 FAKE_CLASS=greeter ;;
        manager) export FAKE_CLASS=manager ;;
        tty) export FAKE_TYPE=tty ;;
        remote) export FAKE_REMOTE=yes ;;
    esac
    output=$(run_scan 1000)
    [[ $output == *'no desktop login yet'* && ! -e /var/lib/avalonos/cis-firstscan.done && ! -e $tmp/count ]]
    echo "ok: $scenario session: waiting, no scan"
done
# Recreate the original predicate and run the scan path with a harmless oscap stub.
export FAKE_UID=1000 FAKE_CLASS=manager FAKE_TYPE=wayland FAKE_REMOTE=no
cat > "$tmp/bin/oscap" <<'STUB'
#!/usr/bin/env bash
printf 'x\n' >> "$SCAN_COUNTER"
exit 1
STUB
if "$AVALONOS_CIS_LOGINCTL" list-sessions --no-legend | awk -v uid=1000 '$2 == uid { found = 1 } END { exit !found }'; then
    oscap
fi || :
[[ -s $tmp/count ]] || { echo 'FAIL: original manager-session check did not start scan' >&2; exit 1; }
rm -f "$tmp/count"
cat > "$tmp/bin/oscap" <<'WRAPPER'
#!/usr/bin/env bash
printf 'x\n' >> "$SCAN_COUNTER"
exec "$REAL_OSCAP" "$@"
WRAPPER
export FAKE_CLASS=user
run_scan 1001
[[ ! -e /var/lib/avalonos/cis-firstscan.done && ! -e $tmp/count ]]
echo 'ok: uid 1001 login: no scan, no stamp'
target=$tmp/target
printf 'unchanged\n' > "$target"
ln -s "$target" "$home/AvalonOS-CIS-report.html"
report_owned=1
run_scan 1000
report=$home/AvalonOS-CIS-report.html
results=/var/lib/avalonos/cis-firstscan/results.xml
[[ -f $report && ! -L $report && -f $results && -f /var/lib/avalonos/cis-firstscan.done ]]
[[ $(stat -c '%u %a' "$report") == '1000 600' && $(cat "$target") == unchanged ]]
# Planted values must never appear; every '$y$'/'$6$'-style hash token in the
# output must also be in the shipped SCAP content (the SSG rule text carries a
# documentation example hash), so no hash from this system leaked.
printf '%s\n' "$plant" "PLANTEDSALT${salt}" "PLANTEDHASH${salt}" "$marker" > "$tmp/patterns"
# shellcheck disable=SC2016
hash_re='\$(y|gy|7|6|5|2[abxy]|1|md5|sha1)\$[[:alnum:]./$]+'
LC_ALL=C grep -Eoh "$hash_re" "$ds" "$tailoring" | LC_ALL=C sort -u > "$tmp/ds-hashes"
for f in "$report" "$results"; do
    if grep -Fq -f "$tmp/patterns" "$f"; then echo "FAIL: planted value in $f" >&2; exit 1; fi
    LC_ALL=C grep -Eoh "$hash_re" "$f" | LC_ALL=C sort -u > "$tmp/out-hashes" || :
    if [[ -n $(comm -23 "$tmp/out-hashes" "$tmp/ds-hashes") ]]; then echo "FAIL: non-content hash token in $f" >&2; exit 1; fi
    printf 'ok: %s: %s y-hash and %s 6-hash occurrences, all from the shipped SCAP rule text; no planted values\n' \
        "$f" "$(grep -Fo '$y$' "$f" | wc -l)" "$(grep -Fo '$6$' "$f" | wc -l)"
done
echo 'ok: report delivered 0600 to uid 1000, symlink replaced not followed, stamp written'
before=$(stat -c '%i %Y' "$report")
count=$(wc -l < "$tmp/count")
run_scan 1000
[[ $(stat -c '%i %Y' "$report") == "$before" && $(wc -l < "$tmp/count") == "$count" ]]
echo 'ok: second login: no oscap run, report unchanged'
rm -f /var/lib/avalonos/cis-firstscan.done
cat > "$tmp/bin/oscap" <<'STUB'
#!/usr/bin/env bash
exit 1
STUB
run_scan 1000
[[ ! -e /var/lib/avalonos/cis-firstscan.done ]]
echo 'ok: failing oscap: no stamp (retry next login)'
if (( negative )); then
    # Negative control: the same evaluation WITHOUT --without-syschar (what the
    # script must never do). The gate's detector must flag the leak, proving the
    # positive run above was clean for a real reason.
    raw_rc=0
    "$real_oscap" xccdf eval --profile xccdf_com.avalonwavesoftware_profile_avalonos_workstation_l2_tailored \
        --tailoring-file "$tailoring" --results "$tmp/raw.xml" --report "$tmp/raw.html" "$ds" >/dev/null 2>&1 || raw_rc=$?
    (( raw_rc == 0 || raw_rc == 2 )) || { echo 'negative control evaluation failed' >&2; exit 1; }
    LC_ALL=C grep -Eoh "$hash_re" "$tmp/raw.html" "$tmp/raw.xml" | LC_ALL=C sort -u > "$tmp/raw-hashes" || :
    if [[ -z $(comm -23 "$tmp/raw-hashes" "$tmp/ds-hashes") ]] || ! grep -Fq -f "$tmp/patterns" "$tmp/raw.html"; then
        echo 'FAIL: negative control: syschar output did not show the planted hash (detector or setup broken)' >&2; exit 1
    fi
    echo "negative control: without --without-syschar the report embeds the planted hash ($(grep -Fo "$plant" "$tmp/raw.html" | wc -l) times); detector flags it"
fi
rm -f "$report"
echo 'cis-firstscan gate passed'
