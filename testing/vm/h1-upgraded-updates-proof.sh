#!/usr/bin/env bash
# Guest-side VM proof checks for QA-045-H1 on an upgraded v0.4.0 -> 0.4.5 VM.
# Run as root on the guest:
#   Phase 1 (before GUI Update all):
#     sudo bash testing/vm/h1-upgraded-updates-proof.sh --pre --user qa [--gui-count N]
#   Phase 2 (after GUI Update all via Software Center):
#     sudo bash testing/vm/h1-upgraded-updates-proof.sh --post --user qa \
#       --expected-boot-id <uuid> --expected-upgraded <N>
# Never handles secrets, keys, or passwords.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
export LC_ALL=C

MODE=pre
QA_USER=qa
GUI_COUNT=""
ALLOW_ZERO=0
EXPECTED_BOOT_ID=""
EXPECTED_UPGRADED=""

usage() {
    cat >&2 <<'EOF'
usage: h1-upgraded-updates-proof.sh [--pre | --post] [--user USER]
       [--gui-count N] [--allow-zero]
       [--expected-boot-id UUID] [--expected-upgraded N]
EOF
    exit 2
}

while (( $# )); do
    case $1 in
        --pre) MODE=pre; shift ;;
        --post) MODE=post; shift ;;
        --user) (( $# >= 2 )) || usage; QA_USER=$2; shift 2 ;;
        --gui-count) (( $# >= 2 )) || usage; GUI_COUNT=$2; shift 2 ;;
        --allow-zero) ALLOW_ZERO=1; shift ;;
        --expected-boot-id) (( $# >= 2 )) || usage; EXPECTED_BOOT_ID=$2; shift 2 ;;
        --expected-upgraded) (( $# >= 2 )) || usage; EXPECTED_UPGRADED=$2; shift 2 ;;
        -h|--help) usage ;;
        *) usage ;;
    esac
done

[[ $(id -u) == 0 ]] || { echo "FAIL: must run as root" >&2; exit 1; }
id "$QA_USER" >/dev/null 2>&1 || { echo "FAIL: user $QA_USER not found" >&2; exit 1; }

ok=0
fail=0
pass() { printf 'PASS: %s\n' "$*"; ok=$((ok + 1)); }
nok()  { printf 'FAIL: %s\n' "$*"; fail=$((fail + 1)); }

check_sysimage_perms() {
    local d=/usr/lib/sysimage/libdnf5
    local f=/usr/lib/sysimage/libdnf5/packages.toml
    if [[ -d $d && ! -L $d && $(stat -c '%u %g %a' "$d") == "0 0 755" ]]; then
        pass "$d is root:root 0755"
    else
        nok "$d expected root:root 0755, got $(stat -c '%u %g %a %F' "$d" 2>&1 || true)"
    fi
    if [[ -f $f && ! -L $f && $(stat -c '%u %g %a' "$f") == "0 0 644" ]]; then
        pass "$f is root:root 0644"
    else
        nok "$f expected root:root 0644, got $(stat -c '%u %g %a %F' "$f" 2>&1 || true)"
    fi
}

check_cis_umask_intact() {
    if grep -Eq '^[[:space:]]*umask[[:space:]]+027\b' /etc/profile.d/avalonos-umask.sh \
        && grep -Eq '^[[:space:]]*UMASK[[:space:]]+027\b' /etc/login.defs; then
        pass "CIS umask 027 hardening intact"
    else
        nok "CIS umask 027 hardening weakened or missing"
    fi
}

parse_check_update_keys() {
    # Extract sorted unique "name.arch" lines from `dnf5 -q check-update` stdout.
    awk 'NF >= 3 && $1 ~ /\./ && $1 !~ /^Obsoleting/ && $1 !~ /^Security:/ { print $1 }' | sort -u
}

run_root_check_update() {
    local out_file=$1 err_file=$2 rc=0
    /usr/bin/timeout 600 /usr/bin/dnf5 -q check-update </dev/null >"$out_file" 2>"$err_file" || rc=$?
    printf '%d' "$rc"
}

TMP=$(mktemp -d /tmp/h1-vm-proof.XXXXXXXX)
trap 'rm -rf -- "$TMP"' EXIT

check_cis_umask_intact
check_sysimage_perms

if [[ $MODE == pre ]]; then
    # diag-045g: non-root `dnf5 check-update` uses ~/.cache/libdnf5 and fails on
    # the OpenPGP key-import prompt (AvalonOS intentionally never imports keys).
    # Parity is verified between root `dnf5 check-update`, the Option 2 root
    # helper `sc-update-list`, and the Software Center GUI Updates count.
    root_rc=$(run_root_check_update "$TMP/root.out" "$TMP/root.err")
    if (( root_rc == 0 || root_rc == 100 )); then
        pass "root dnf5 check-update exited cleanly (rc=$root_rc)"
    else
        nok "root dnf5 check-update failed (rc=$root_rc): $(head -n 3 "$TMP/root.err")"
    fi
    parse_check_update_keys < "$TMP/root.out" > "$TMP/root.keys"
    root_count=$(wc -l < "$TMP/root.keys")
    if (( ALLOW_ZERO == 1 || root_count > 0 )); then
        pass "root pending update count=$root_count"
    else
        nok "expected >0 pending updates on upgraded 0.4.0 VM, got 0"
    fi

    # Query the Option 2 read-only root helper (`sc-update-list list-updates`).
    qa_uid=$(/usr/bin/id -u "$QA_USER")
    helper_rc=0
    printf '{}' | /usr/bin/env "PKEXEC_UID=$qa_uid" /usr/bin/timeout 600 \
        /usr/libexec/avalonos/sc-update-list list-updates >"$TMP/helper.out" 2>"$TMP/helper.err" || helper_rc=$?
    if (( helper_rc == 0 )) && /usr/bin/python3 - "$TMP/helper.out" >"$TMP/helper.keys" 2>"$TMP/helper.parse.err" <<'PY'
import json, sys
MAX_BYTES = 512 * 1024
with open(sys.argv[1], "rb") as fh:
    raw = fh.read(MAX_BYTES + 1)
assert len(raw) <= MAX_BYTES, "helper output exceeds 512 KiB"
lines = [ln for ln in raw.decode("utf-8").splitlines() if ln.strip()]
result = None
for ln in lines:
    obj = json.loads(ln)
    if obj.get("type") == "result":
        result = obj
assert result is not None, "missing result envelope"
assert result.get("ok") is True and result.get("code") == "ok", f"helper error: {result}"
detail = result.get("detail")
assert isinstance(detail, dict), "missing detail"
pkgs = detail.get("packages")
assert isinstance(pkgs, list) and len(pkgs) <= 200 and detail.get("count") == len(pkgs), "count mismatch"
for pkg in pkgs:
    assert isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and pkg["name"]
    assert isinstance(pkg.get("arch"), str) and pkg["arch"]
    print(f'{pkg["name"]}.{pkg["arch"]}')
PY
    then
        sort -u -o "$TMP/helper.keys" "$TMP/helper.keys"
        helper_count=$(wc -l < "$TMP/helper.keys")
        if diff -u "$TMP/root.keys" "$TMP/helper.keys" >/dev/null; then
            pass "sc-update-list list-updates matches root dnf5 check-update ($helper_count items)"
        else
            nok "sc-update-list ($helper_count) != root dnf5 check-update ($root_count)"
        fi
    else
        nok "sc-update-list list-updates failed (rc=$helper_rc): $(head -n 3 "$TMP/helper.err" "$TMP/helper.parse.err" 2>/dev/null)"
    fi

    if [[ -n $GUI_COUNT ]]; then
        if [[ $GUI_COUNT =~ ^[0-9]+$ ]] && (( GUI_COUNT == root_count )); then
            pass "Software Center GUI Updates tab count ($GUI_COUNT) equals root count ($root_count)"
        else
            nok "Software Center GUI Updates tab count ($GUI_COUNT) != root count ($root_count)"
        fi
    fi

    if pkaction --verbose --action-id org.avalonos.softwarecenter.update-list 2>/dev/null \
        | grep -Eq 'implicit active:[[:space:]]*auth_admin_keep$'; then
        pass "polkit org.avalonos.softwarecenter.update-list enforces auth_admin_keep"
    else
        nok "polkit org.avalonos.softwarecenter.update-list missing implicit active auth_admin_keep"
    fi

    if pkaction --verbose --action-id org.avalonos.softwarecenter.update-all 2>/dev/null \
        | grep -Eq 'implicit active:[[:space:]]*auth_admin$'; then
        pass "polkit org.avalonos.softwarecenter.update-all enforces auth_admin"
    else
        nok "polkit org.avalonos.softwarecenter.update-all missing implicit active auth_admin"
    fi

    printf 'INFO: boot_id=%s root_count=%d\n' "$(cat /proc/sys/kernel/random/boot_id)" "$root_count"
else
    # --- Post-GUI Update all checks ---
    if [[ -n $EXPECTED_BOOT_ID ]]; then
        actual_boot_id=$(cat /proc/sys/kernel/random/boot_id)
        if [[ $actual_boot_id == "$EXPECTED_BOOT_ID" ]]; then
            pass "boot_id unchanged after GUI Update all (no automatic reboot)"
        else
            nok "boot_id changed ($EXPECTED_BOOT_ID -> $actual_boot_id)"
        fi
    fi

    root_rc=$(run_root_check_update "$TMP/root.out" "$TMP/root.err")
    if (( root_rc == 0 )); then
        pass "root dnf5 check-update reports 0 pending (rc=0)"
    else
        nok "expected root_rc=0 after Update all; got root_rc=$root_rc"
    fi

    if python3 - /var/lib/avalonos/software-center/history.jsonl "$EXPECTED_UPGRADED" <<'PY'
import json, sys
path, exp = sys.argv[1], sys.argv[2]
lines = [l for l in open(path, encoding="utf-8").read().splitlines() if l.strip()]
assert lines, "empty history"
last = json.loads(lines[-1])
assert last.get("verb") == "update-all", f"verb={last.get('verb')}"
assert last.get("result") == "ok", f"result={last.get('result')}"
rpm = last.get("outcome", {}).get("rpm", {})
assert rpm.get("failed") == 0, f"rpm.failed={rpm.get('failed')}"
if exp:
    assert rpm.get("updated") == int(exp), f"rpm.updated={rpm.get('updated')} != {exp}"
PY
    then
        pass "history.jsonl recorded update-all result=ok with rpm.failed=0"
    else
        nok "history.jsonl missing valid update-all result=ok record"
    fi

    if /usr/libexec/avalonos/boot-baseline verify >/dev/null 2>&1; then
        pass "boot-baseline verify rc=0"
    else
        nok "boot-baseline verify failed"
    fi

    if [[ $(getenforce 2>/dev/null || true) == "Enforcing" ]]; then
        pass "SELinux Enforcing"
    else
        nok "SELinux not Enforcing"
    fi
fi

printf 'h1-upgraded-updates-proof (%s): %d PASS, %d FAIL\n' "$MODE" "$ok" "$fail"
exit $(( fail == 0 ? 0 : 1 ))
