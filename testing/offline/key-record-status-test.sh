#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
t=$(mktemp -d)
trap 'rm -rf -- "$t"' EXIT
mkdir "$t/bin"
printf '%s\n' '-----BEGIN PGP PUBLIC KEY BLOCK-----' > "$t/input.asc"
cat > "$t/bin/realpath" <<'MOCK'
#!/usr/bin/env python3
import os, sys
try:
    if not os.path.exists(sys.argv[-1]):
        sys.exit(1)
    print(os.path.realpath(sys.argv[-1]))
except OSError:
    sys.exit(1)
MOCK
cat > "$t/bin/gpg" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' 'pub:::::::::' 'fpr:::::::::1111111111111111111111111111111111111111:' 'uid:::::::::TEST-ONLY:'
MOCK
cat > "$t/bin/awk" <<'MOCK'
#!/usr/bin/env bash
if [[ $* == *'"sec"'* ]]; then
    case $AWK_MODE in
        match) exit 0 ;;
        missing) exit 1 ;;
        error) exit 2 ;;
        signal) kill -TERM $$ ;;
    esac
fi
exec /usr/bin/awk "$@"
MOCK
chmod +x "$t/bin/gpg" "$t/bin/awk" "$t/bin/realpath"
for mode in match missing error signal; do
    rc=0
    output=$(env PATH="$t/bin:/usr/bin:/bin" ROOT="$ROOT" AVALONOS_TEST_BUILD=1 AVALONOS_TEST_KEY_FILE="$t/input.asc" AWK_MODE="$mode" bash -c '. "$ROOT/scripts/avalonos-keys.sh"' 2>&1) || rc=$?
    case $mode in
        missing) [[ $rc == 0 ]] ;;
        match) [[ $rc == 2 && $output == *'test key must be public-only'* ]] ;;
        error|signal) [[ $rc == 2 && $output == *'cannot inspect test key records'* ]] ;;
    esac || { printf 'unexpected result for %s: status %s, %s\n' "$mode" "$rc" "$output" >&2; exit 1; }
done
echo 'key-record-status: PASS'
