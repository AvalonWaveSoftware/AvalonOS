#!/usr/bin/env bash
# Shipped /etc/yum.repos.d/avalonos.repo: syntax, gpg fields, key path, dnf parse.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SPEC="$ROOT/packaging/rpm/avalonos.spec"
IN="$ROOT/packaging/rpm/avalonos.repo.in"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fails=0
ok()  { echo "ok    $*"; pass=$((pass+1)); }
nok() { echo "FAIL  $*"; fails=$((fails+1)); }

baseurl="$(awk '/^%global avalonos_repo_baseurl / {print $3; exit}' "$SPEC")"
[ -n "$baseurl" ] || { echo "FAIL  no avalonos_repo_baseurl in spec"; exit 1; }
if [ "$baseurl" = "https://avalonwavesoftware.github.io/AvalonOS/repo" ]; then
    ok "spec baseurl prefix $baseurl"
else
    nok "unexpected baseurl prefix: $baseurl"
fi

# Match the spec %install substitution (release key name).
sed -e "s|@AVALONOS_REPO_BASEURL@|${baseurl}|g" \
    -e 's|@AVALONOS_KEY@|RPM-GPG-KEY-avalonos|g' \
    "$IN" > "$T/avalonos.repo"

python3 - "$T/avalonos.repo" <<'PY' && ok "repo file is parseable INI" || nok "repo INI parse"
import sys
from pathlib import Path
p = Path(sys.argv[1])
section = None
kv = {}
for raw in p.read_text().splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if line.startswith("[") and line.endswith("]"):
        section = line[1:-1]
        continue
    if "=" not in line or section is None:
        sys.exit(1)
    k, _, v = line.partition("=")
    kv[k.strip()] = v.strip()
need = {
    "baseurl": "https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/",
    "enabled": "1",
    "gpgcheck": "1",
    "repo_gpgcheck": "1",
    "gpgkey": "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos",
    "sslverify": "1",
    "skip_if_unavailable": "1",
}
missing = [f"{k}={v} (got {kv.get(k)!r})" for k, v in need.items() if kv.get(k) != v]
if section != "avalonos" or missing:
    print("bad fields:", section, missing)
    sys.exit(1)
# DNF variables must remain unexpanded.
text = p.read_text()
if "$releasever" not in text or "$basearch" not in text:
    print("DNF variables missing from baseurl")
    sys.exit(1)
PY

# The production key is packaged next to the repo file, and exists in the tree.
if grep -q '%{_sysconfdir}/pki/rpm-gpg/%{avalonos_key}' "$SPEC" \
        && grep -q '%config(noreplace) %{_sysconfdir}/yum.repos.d/avalonos.repo' "$SPEC"; then
    ok "spec packages repo file (%config(noreplace)) and key"
else
    nok "spec does not package repo file and key"
fi
if [ -f "$ROOT/keys/RPM-GPG-KEY-avalonos" ]; then
    ok "keys/RPM-GPG-KEY-avalonos exists in the tree"
else
    nok "production public key missing from keys/"
fi

if command -v dnf >/dev/null 2>&1; then
    # Point dnf at the generated file only; do not fetch.
    if dnf --setopt=reposdir="$T" --setopt=cachedir="$T/cache" \
            --setopt=varsdir="$T/vars" --refresh=false \
            repoinfo avalonos >"$T/dnf.out" 2>"$T/dnf.err"; then
        ok "dnf repoinfo parses avalonos.repo"
    else
        # Some dnf builds still parse but fail on missing vars or metadata.
        if grep -qiE 'does not have a valid|Error parsing|unknown option' "$T/dnf.err" "$T/dnf.out"; then
            nok "dnf rejected the repo file"; sed 's/^/      /' "$T/dnf.err" "$T/dnf.out" | head -10
        else
            ok "dnf accepted repo syntax (info may fail without metadata)"
        fi
    fi
else
    echo "SKIP  dnf not installed (INI and gpg field checks still ran)"
fi

# Both build kinds retain the spec's production URL and reject obsolete overrides.
awk '/^ROOT="/ { print "ROOT=\"$TEST_SOURCE_ROOT\""; next }
     /^# Source0 carries only/ { print "exit 0"; exit } { print }' \
    "$ROOT/scripts/build-rpms.sh" > "$T/validate-build.sh"
export TEST_SOURCE_ROOT="$ROOT"
for kind in 0 1; do
    if env -u AVALONOS_TEST_REPO_BASEURL AVALONOS_TEST_BUILD="$kind" bash "$T/validate-build.sh" "$T/top" "$T/repo" >/dev/null 2>&1; then
        ok "build kind $kind accepted"
    else
        nok "build kind $kind rejected"
    fi
    if AVALONOS_TEST_BUILD="$kind" AVALONOS_TEST_REPO_BASEURL='http://10.0.2.2:18080/repo' bash "$T/validate-build.sh" "$T/top" "$T/repo" >/dev/null 2>&1; then
        nok "obsolete URL override accepted"
    else
        ok "obsolete URL override refused"
    fi
done
if ! grep -q 'avalonos_repo_baseurl\|TEST_REPO_BASEURL=' "$ROOT/scripts/build-rpms.sh"; then
    ok "build script does not override the spec URL"
else
    nok "build script overrides the spec URL"
fi

echo "avalonos-repo-test: $pass passed, $fails failed"
[ "$fails" -eq 0 ]
