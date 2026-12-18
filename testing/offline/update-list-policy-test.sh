#!/usr/bin/env bash
# Offline gate: the read-only update-list action and its packaging.
# Does not spawn pkexec. Existing auth_admin actions must stay auth_admin.
set -euo pipefail
root="${1:-$(cd -- "$(dirname -- "$0")/../.." && pwd)}"
policy="$root/packaging/sc-helper/org.avalonos.softwarecenter.policy"
spec="$root/packaging/rpm/avalonos-rs.spec"
rules="$root/packaging/sc-helper/50-avalonos-softwarecenter.rules"
bin="$root/rust/sc-helper/src/bin/sc-update-list.rs"
lib="$root/rust/sc-helper/src/updatelist.rs"
updateall="$root/rust/sc-helper/src/updateall.rs"

python3 - "$policy" "$spec" <<'PY'
import sys
import xml.etree.ElementTree as E
policy, spec = sys.argv[1:]
root = E.parse(policy).getroot()
actions = {a.attrib["id"]: a for a in root.findall("action")}
required = [
    "org.avalonos.softwarecenter.apps",
    "org.avalonos.softwarecenter.docs",
    "org.avalonos.softwarecenter.update-all",
    "org.avalonos.softwarecenter.source",
    "org.avalonos.softwarecenter.core-source",
    "org.avalonos.softwarecenter.autoupdate",
]
for action_id in required:
    action = actions[action_id]
    defaults = action.find("defaults")
    assert defaults.find("allow_any").text == "no", action_id
    assert defaults.find("allow_inactive").text == "no", action_id
    assert defaults.find("allow_active").text == "auth_admin", action_id
new = actions["org.avalonos.softwarecenter.update-list"]
defaults = new.find("defaults")
assert defaults.find("allow_any").text == "no"
assert defaults.find("allow_inactive").text == "no"
assert defaults.find("allow_active").text == "auth_admin_keep"
notes = [a for a in new.findall("annotate") if a.attrib.get("key") == "org.freedesktop.policykit.exec.path"]
assert len(notes) == 1 and notes[0].text == "/usr/libexec/avalonos/sc-update-list"
assert "$(command_line)" not in E.tostring(new, encoding="unicode")
yes = [a for a in root.findall("action") if a.find("defaults/allow_active").text == "yes"]
admin = [a for a in root.findall("action") if a.find("defaults/allow_active").text == "auth_admin"]
assert len(yes) == 0, len(yes)
assert len(admin) == 6, len(admin)
assert len(actions) == 7
text = open(spec, encoding="utf-8").read()
install = text.split("%install", 1)[1].split("%post", 1)[0]
files = text.split("%files", 1)[1]
assert "sc-update-list" in install
assert "%{_libexecdir}/avalonos/sc-update-list" in files
assert "%dir %{_libexecdir}/avalonos/sc-update-list" not in text
PY

grep -q -- 'org.avalonos.softwarecenter.' "$rules"
grep -q -- 'polkit.Result.NO' "$rules"
grep -q -- 'isInGroup("wheel")' "$rules"
if grep -q -- 'update-list' "$rules"; then
    echo 'FAIL: softwarecenter rules must not special-case update-list' >&2
    exit 1
else
    status=$?
    if [ "$status" -ne 1 ]; then
        exit "$status"
    fi
fi
grep -q -- 'privileged_entry' "$bin"
grep -q -- 'updatelist::execute_verb_locked' "$bin"
grep -q -- 'list-updates' "$lib"
grep -q -- 'HelperLock' "$lib"
grep -q -- 'list_pending' "$lib"
if grep -q -- 'dispatch' "$bin"; then
    echo 'FAIL: sc-update-list must not call dispatch' >&2
    exit 1
else
    status=$?
    if [ "$status" -ne 1 ]; then
        exit "$status"
    fi
fi
if grep -qw -- 'dispatch' "$lib"; then
    echo 'FAIL: updatelist must not call dispatch' >&2
    exit 1
else
    status=$?
    if [ "$status" -ne 1 ]; then
        exit "$status"
    fi
fi
if grep -q -- '"list-updates" =>' "$updateall"; then
    echo 'FAIL: dispatch must not gain a list-updates arm' >&2
    exit 1
else
    status=$?
    if [ "$status" -ne 1 ]; then
        exit "$status"
    fi
fi
grep -q -- 'pub fn list_pending' "$updateall"
"$root/scripts/check-packaged-dirs.sh" --tree "$root"
echo 'PASS: update-list policy and packaging'
