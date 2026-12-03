#!/usr/bin/env bash
# P-I52-011: oscap-based tailoring check. scap-cis-test.sh only greps the
# tailoring file; this gate asks oscap itself which rules the shipped
# tailored profile selects, and compares that with the base profile.
#
# Pass: every tailoring <select> idref is a rule in the datastream, every
# select is selected="false", and the oscap-resolved tailored profile is
# exactly the base profile minus those rules (no more, no fewer).
# Needs openscap-scanner (Fedora 44). Optional: --tailoring FILE to check
# another tailoring (used by the negative controls).
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
dir=$root/packaging/rpm/scap-l2
ds=$dir/ssg-avalonos-ds.xml
tailoring=$dir/avalonos-workstation-l2-tailoring.xml
base_profile=xccdf_org.ssgproject.content_profile_avalonos_workstation_l2
while (( $# )); do
    case $1 in
        --tailoring) (( $# >= 2 )) && [[ -f $2 ]] || { echo "usage: $0 [--tailoring FILE]" >&2; exit 2; }; tailoring=$2; shift 2 ;;
        *) echo "usage: $0 [--tailoring FILE]" >&2; exit 2 ;;
    esac
done
command -v oscap >/dev/null 2>&1 || { echo 'FAIL: oscap (openscap-scanner) not installed' >&2; exit 1; }
[[ -f $ds && -f $tailoring ]] || { echo "FAIL: missing $ds or $tailoring" >&2; exit 1; }
work=$(mktemp -d /tmp/scap-tailoring-gate.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
ok=0 fail=0
pass() { echo "ok    $*"; ok=$((ok+1)); }
nok() { echo "FAIL  $*"; fail=$((fail+1)); }
rules_of() { grep -o 'xccdf_org\.ssgproject\.content_rule_[A-Za-z0-9_.-]*' "$1" | sort -u; }

tprofile=$(python3 - "$tailoring" <<'PY'
import sys, xml.etree.ElementTree as ET
ns = {"x": "http://checklists.nist.gov/xccdf/1.2"}
t = ET.parse(sys.argv[1]).getroot()
profiles = t.findall("x:Profile", ns)
if len(profiles) != 1:
    sys.exit("expected exactly one tailored Profile")
print(profiles[0].get("id"))
PY
) || { echo 'FAIL: cannot parse tailoring' >&2; exit 1; }
extends=$(python3 - "$tailoring" <<'PY'
import sys, xml.etree.ElementTree as ET
ns = {"x": "http://checklists.nist.gov/xccdf/1.2"}
print(ET.parse(sys.argv[1]).getroot().find("x:Profile", ns).get("extends", ""))
PY
)
python3 - "$tailoring" > "$work/selects.txt" <<'PY'
import sys, xml.etree.ElementTree as ET
ns = {"x": "http://checklists.nist.gov/xccdf/1.2"}
for s in ET.parse(sys.argv[1]).getroot().find("x:Profile", ns).findall("x:select", ns):
    print(s.get("idref"), s.get("selected"))
PY
[[ $extends == "$base_profile" ]] && pass "tailored profile extends $base_profile" || nok "tailored profile extends '$extends', expected $base_profile"
awk '$2 != "false" {bad=1} END {exit bad}' "$work/selects.txt" && pass "every tailoring select is selected=false" || nok "a tailoring select is not selected=false"
awk '{print $1}' "$work/selects.txt" | sort -u > "$work/deselected.txt"
[[ $(wc -l < "$work/deselected.txt") -eq $(wc -l < "$work/selects.txt") ]] && pass "no duplicate selects" || nok "duplicate selects"

# The only rules Master Chief allowed out of the profile: 4 waivers
# (2026-11-27) and the 16 login-banner rules (2026-12-02). Any other
# deselection (for example a root-account rule) fails this gate.
cat > "$work/allowed.txt" <<'LIST'
accounts_maximum_age_login_defs
accounts_password_pam_minclass
accounts_password_set_max_life_existing
service_systemd-journal-upload_enabled
avalonos_banner_text_approved
avalonos_tuigreet_issue_banner
banner_etc_issue_cis
banner_etc_issue_net_cis
banner_etc_motd_cis
dconf_gnome_banner_enabled
dconf_gnome_login_banner_text
file_groupowner_etc_issue
file_groupowner_etc_issue_net
file_groupowner_etc_motd
file_owner_etc_issue
file_owner_etc_issue_net
file_owner_etc_motd
file_permissions_etc_issue
file_permissions_etc_issue_net
file_permissions_etc_motd
LIST
sed 's/^/xccdf_org.ssgproject.content_rule_/' "$work/allowed.txt" | sort -u > "$work/allowed-ids.txt"
if cmp -s "$work/allowed-ids.txt" "$work/deselected.txt"; then
    pass "deselected set is exactly the 20 approved rules"
else
    nok "deselected set differs from the approved list: $(diff "$work/allowed-ids.txt" "$work/deselected.txt" | grep '^[<>]' | head -5 | tr '\n' ' ')"
fi
oscap xccdf generate guide --profile "$base_profile" "$ds" > "$work/base.html" 2> "$work/base.err" \
    && pass "oscap resolves base profile" || nok "oscap failed on base profile: $(tail -1 "$work/base.err")"
oscap xccdf generate guide --tailoring-file "$tailoring" --profile "$tprofile" "$ds" > "$work/tailored.html" 2> "$work/tailored.err" \
    && pass "oscap resolves tailored profile $tprofile" || nok "oscap failed on tailored profile: $(tail -1 "$work/tailored.err")"
if [[ -s $work/tailored.err ]]; then nok "oscap warnings on tailoring: $(head -3 "$work/tailored.err" | tr '\n' ' ')"; fi
rules_of "$work/base.html" > "$work/base.txt"
rules_of "$work/tailored.html" > "$work/tailored.txt"
oscap info --profile "$base_profile" "$ds" >/dev/null 2>&1 || nok "oscap info on base profile failed"
# Every deselected rule must exist in the base profile (catches a typo that
# would silently deselect nothing).
missing=$(comm -23 "$work/deselected.txt" "$work/base.txt")
[[ -z $missing ]] && pass "all $(wc -l < "$work/deselected.txt") deselected rules are in the base profile" || nok "deselected rules not in the base profile: $missing"
comm -23 "$work/base.txt" "$work/deselected.txt" > "$work/expected.txt"
if cmp -s "$work/expected.txt" "$work/tailored.txt"; then
    pass "oscap tailored selection = base ($(wc -l < "$work/base.txt")) - deselected ($(wc -l < "$work/deselected.txt")) = $(wc -l < "$work/tailored.txt") rules"
else
    nok "oscap tailored selection differs from base minus deselected: $(diff "$work/expected.txt" "$work/tailored.txt" | head -5 | tr '\n' ' ')"
fi
echo "scap-tailoring-oscap-gate: $ok ok, $fail failed"
(( fail == 0 ))
