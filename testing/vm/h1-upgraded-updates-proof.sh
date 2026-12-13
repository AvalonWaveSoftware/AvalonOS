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

run_check_update() {
    local who=$1 out_file=$2 err_file=$3 rc=0
    if [[ $who == root ]]; then
        /usr/bin/dnf5 -q check-update >"$out_file" 2>"$err_file" || rc=$?
    else
        /usr/sbin/runuser -u "$who" -- /usr/bin/dnf5 -q check-update >"$out_file" 2>"$err_file" || rc=$?
    fi
    printf '%d' "$rc"
}

TMP=$(mktemp -d /tmp/h1-vm-proof.XXXXXXXX)
trap 'rm -rf -- "$TMP"' EXIT

check_cis_umask_intact
check_sysimage_perms

if [[ $MODE == pre ]]; then
    root_rc=$(run_check_update root "$TMP/root.out" "$TMP/root.err")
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

    user_rc=$(run_check_update "$QA_USER" "$TMP/user.out" "$TMP/user.err")
    if (( user_rc == root_rc )) && ! grep -qi 'packages\.toml\|error opening file' "$TMP/user.err"; then
        pass "non-root ($QA_USER) dnf5 check-update rc=$user_rc matches root (no packages.toml error)"
    else
        nok "non-root ($QA_USER) dnf5 check-update rc=$user_rc (expected $root_rc): $(head -n 3 "$TMP/user.err")"
    fi
    parse_check_update_keys < "$TMP/user.out" > "$TMP/user.keys"
    if diff -u "$TMP/root.keys" "$TMP/user.keys" >/dev/null; then
        pass "non-root dnf5 check-update package set matches root ($root_count items)"
    else
        nok "non-root vs root dnf5 check-update mismatch"
    fi

    # Query dnf5daemon-server as QA_USER using the exact scopes of dnf5daemon.rs:255-256.
    if /usr/sbin/runuser -u "$QA_USER" -- /usr/bin/python3 - >"$TMP/daemon.keys" 2>"$TMP/daemon.err" <<'PY'
import sys
from gi.repository import Gio, GLib

bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
svc = "org.rpm.dnf.v0"
mgr = "/org/rpm/dnf/v0"
sess = bus.call_sync(
    svc, mgr, "org.rpm.dnf.v0.SessionManager", "open_session",
    GLib.Variant("(a{sv})", ({
        "load_system_repo": GLib.Variant("b", True),
        "load_available_repos": GLib.Variant("b", True),
    },)),
    GLib.VariantType("(o)"), Gio.DBusCallFlags.NONE, 120000, None,
).unpack()[0]
try:
    def rpm_list(opts):
        return bus.call_sync(
            svc, sess, "org.rpm.dnf.v0.rpm.Rpm", "list",
            GLib.Variant("(a{sv})", (opts,)),
            GLib.VariantType("(aa{sv})"), Gio.DBusCallFlags.NONE, 120000, None,
        ).unpack()[0]

    avail = rpm_list({
        "package_attrs": GLib.Variant("as", ["name", "arch", "evr", "repo_id", "summary", "download_size"]),
        "scope": GLib.Variant("s", "upgrades"),
        "latest-limit": GLib.Variant("i", 1),
    })
    inst = rpm_list({
        "package_attrs": GLib.Variant("as", ["name", "arch", "evr"]),
        "scope": GLib.Variant("s", "upgradable"),
    })
    inst_keys = {(p["name"], p["arch"]) for p in inst}
    keys = sorted({f'{p["name"]}.{p["arch"]}' for p in avail if (p["name"], p["arch"]) in inst_keys})
    for k in keys:
        print(k)
finally:
    bus.call_sync(
        svc, mgr, "org.rpm.dnf.v0.SessionManager", "close_session",
        GLib.Variant("(o)", (sess,)),
        GLib.VariantType("(b)"), Gio.DBusCallFlags.NONE, 30000, None,
    )
PY
    then
        sort -u -o "$TMP/daemon.keys" "$TMP/daemon.keys"
        daemon_count=$(wc -l < "$TMP/daemon.keys")
        if diff -u "$TMP/root.keys" "$TMP/daemon.keys" >/dev/null; then
            pass "dnf5daemon updates as $QA_USER match root dnf check-update ($daemon_count items)"
        else
            nok "dnf5daemon ($daemon_count) != root dnf check-update ($root_count)"
        fi
    else
        nok "dnf5daemon query as $QA_USER failed: $(head -n 3 "$TMP/daemon.err")"
    fi

    if [[ -n $GUI_COUNT ]]; then
        if [[ $GUI_COUNT =~ ^[0-9]+$ ]] && (( GUI_COUNT == root_count )); then
            pass "Software Center GUI Updates tab count ($GUI_COUNT) equals root count ($root_count)"
        else
            nok "Software Center GUI Updates tab count ($GUI_COUNT) != root count ($root_count)"
        fi
    fi

    if pkaction --verbose --action-id org.avalonos.softwarecenter.update-all 2>/dev/null \
        | grep -Eq 'implicit active:[[:space:]]*auth_admin'; then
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

    root_rc=$(run_check_update root "$TMP/root.out" "$TMP/root.err")
    user_rc=$(run_check_update "$QA_USER" "$TMP/user.out" "$TMP/user.err")
    if (( root_rc == 0 && user_rc == 0 )); then
        pass "root and $QA_USER dnf5 check-update both report 0 pending (rc=0)"
    else
        nok "expected rc=0 after Update all; got root_rc=$root_rc user_rc=$user_rc"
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
