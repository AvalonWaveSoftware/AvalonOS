#!/usr/bin/env bash
set -u
parse_exec_path() {
  sed -n -e 's/^[[:space:]]*annotation:[[:space:]]*org\.freedesktop\.policykit\.exec\.path[[:space:]]*->[[:space:]]*//p' \
    -e 's/^[[:space:]]*org\.freedesktop\.policykit\.exec\.path:[[:space:]]*//p'
}
main() {
fail=0
check() { if "$@"; then echo "PASS: $label"; else echo "FAIL: $label"; fail=1; fi; }
if [[ $(id -u) != 0 ]]; then echo 'FAIL: must run as root'; exit 1; fi
policy=/usr/share/polkit-1/actions/org.avalonos.softwarecenter.policy
mapfile -t actions < <(python3 - "$policy" <<'PY'
import sys, xml.etree.ElementTree as E
try:
 for a in E.parse(sys.argv[1]).getroot().findall('action'): print(a.attrib['id'])
except Exception as e:
 print(f'policy read error: {e}', file=sys.stderr)
PY
)
if ((${#actions[@]} == 0)); then echo 'FAIL: no policy actions found'; exit 1; fi
if id qanw >/dev/null 2>&1; then echo 'FAIL: qanw already exists; refusing to modify it'; exit 1; fi
if ! useradd -M -s /sbin/nologin qanw; then echo 'FAIL: create qanw'; exit 1; fi
pid=''
cleanup() { [[ -z $pid ]] || kill "$pid" 2>/dev/null || :; userdel qanw >/dev/null 2>&1 || echo 'FAIL: remove qanw' >&2; }
trap cleanup EXIT
if id -nG qanw | tr ' ' '\n' | grep -qx wheel; then echo 'FAIL: qanw is in wheel'; exit 1; fi
runuser -u qanw -- sleep 300 &
runner=$!
for _ in {1..50}; do pid=$(pgrep -P "$runner" -u qanw sleep | head -n1 || :); [[ -n $pid ]] && break; sleep 0.1; done
if [[ -z $pid ]]; then echo 'FAIL: start qanw sleep'; exit 1; fi
for action in "${actions[@]}"; do
  info=$(pkaction --verbose --action-id "$action" 2>/dev/null) || info=''
  for pair in 'implicit any:no' 'implicit inactive:no' 'implicit active:auth_admin'; do
    key=${pair%%:*}; expected=${pair#*:}; label="$action $key=$expected"
    check bash -c 'printf "%s\n" "$1" | awk -F: -v k="$2" -v v="$3" '\''$1 ~ "^[[:space:]]*" k "[[:space:]]*$" {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); if ($2 == v) ok=1} END {exit !ok}'\''' _ "$info" "$key" "$expected"
  done
  path=$(printf '%s\n' "$info" | parse_exec_path)
  label="$action exec.path exists, root-owned 0755"
  check bash -c '[[ -n $1 && -f $1 && $(stat -Lc "%u %a" -- "$1") == "0 755" ]]' _ "$path"
  pkcheck --action-id "$action" --process "$pid" >/dev/null 2>&1; status=$?
  label="$action non-wheel not authorized"
  check test "$status" -eq 1
done
kill "$pid" 2>/dev/null || :
pid=''
if userdel qanw; then echo 'PASS: remove qanw'; else echo 'FAIL: remove qanw'; fail=1; fi
trap - EXIT
exit "$fail"
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
