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

# Exercise the actual build-script validation before any staging or network access.
awk '/^ROOT="/ { print "ROOT=\"$TEST_SOURCE_ROOT\""; next }
     /^# Source0 carries only/ { print "exit 0"; exit } { print }' \
    "$ROOT/scripts/build-rpms.sh" > "$T/validate-build.sh"
export TEST_SOURCE_ROOT="$ROOT"
for value in 'http://10.0.2.2:18080/repo' 'http://127.0.0.1/path' 'http://127.0.0.1:1/'; do
    if AVALONOS_TEST_BUILD=1 AVALONOS_TEST_REPO_BASEURL="$value" bash "$T/validate-build.sh" "$T/top" "$T/repo" >/dev/null 2>&1; then
        ok "test URL accepted"
    else
        nok "valid test URL rejected"
    fi
done
if env -u AVALONOS_TEST_REPO_BASEURL AVALONOS_TEST_BUILD=1 bash "$T/validate-build.sh" "$T/top" "$T/repo" >/dev/null 2>&1; then
    ok "default test URL accepted"
else
    nok "default test URL rejected"
fi
for value in '' 'https://10.0.2.2/repo' 'http://10.0.2.3/repo' 'http://127.0.0.1:123456/repo' 'http://127.0.0.1/repo?x=1' 'http://127.0.0.1/repo%20x'; do
    if AVALONOS_TEST_BUILD=1 AVALONOS_TEST_REPO_BASEURL="$value" bash "$T/validate-build.sh" "$T/top" "$T/repo" >/dev/null 2>&1; then
        nok "invalid test URL accepted"
    else
        ok "invalid test URL refused"
    fi
done
for value in '' 'http://127.0.0.1/repo'; do
    if AVALONOS_TEST_BUILD=0 AVALONOS_TEST_REPO_BASEURL="$value" bash "$T/validate-build.sh" "$T/top" "$T/repo" >/dev/null 2>&1; then
        nok "release override accepted"
    else
        ok "release override refused"
    fi
done

# Exercise the real staged-spec rewrite and rpmbuild argument selection without
# building RPMs or contacting the network.
mkdir -p "$T/top/SPECS"
cp "$SPEC" "$T/top/SPECS/avalonos.spec"
awk '/^# The spec.s unconditional global/ { copying=1 }
     /^# SRPMs record/ { copying=0 } copying { print }' "$ROOT/scripts/build-rpms.sh" > "$T/stage.sh"
awk '/^for s in "\$\{SPECS\[@\]\}"; do/ { block++; if (block == 2) copying=1 }
     copying { print; if ($0 == "done") exit }' "$ROOT/scripts/build-rpms.sh" > "$T/build-loop.sh"
if (
    TOP="$T/top"; TEST_BUILD=1; TEST_REPO_BASEURL='http://10.0.2.2:18080/repo'
    SPECS=(avalonos.spec other.spec); WITH=(--with testseed)
    . "$T/stage.sh"
    rpmbuild() { printf '%s\n' 'CALL' "$@" >> "$T/args"; }
    . "$T/build-loop.sh"
    ! grep -q '^%global avalonos_repo_baseurl ' "$TOP/SPECS/avalonos.spec"
) && python3 - "$T/args" <<'PYTEST'
from pathlib import Path
import sys
calls = Path(sys.argv[1]).read_text().split('CALL\n')[1:]
assert len(calls) == 2
assert '--define\navalonos_repo_baseurl http://10.0.2.2:18080/repo\n' in calls[0]
assert 'avalonos_repo_baseurl' not in calls[1]
PYTEST
then
    ok "test spec and rpmbuild URL definition"
else
    nok "test spec or rpmbuild URL definition"
fi

echo "avalonos-repo-test: $pass passed, $fails failed"
[ "$fails" -eq 0 ]
