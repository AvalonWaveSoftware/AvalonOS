#!/usr/bin/env bash
# Check Source0 staging against paths read by RPM build sections, offline.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fails=0
ok()  { echo "ok    $*"; pass=$((pass+1)); }
nok() { echo "FAIL  $*"; fails=$((fails+1)); }

check_tree() {
    python3 - "$1" <<'PY'
import pathlib, re, shlex, sys
root = pathlib.Path(sys.argv[1])
script = (root / 'scripts/build-rpms.sh').read_text()
# Join shell continuations, then locate the staging cp, without executing it.
script = re.sub(r'\\\s*\n\s*', ' ', script)
m = re.search(r'\bcp\s+-a\s+--parents\s+(.*?)(?=\s+["\']?\$stage/avalonos-\$VER/)', script)
if not m:
    sys.exit('cannot find Source0 cp -a --parents staging list')
args = shlex.split(m.group(1))
release = []
has_testsrc = False
for arg in args:
    if 'TESTSRC' in arg:
        has_testsrc = True
    elif arg.startswith('keys/') and '$' in arg:
        release.append('keys/%{avalonos_key}')
    elif '$' in arg or '`' in arg:
        sys.exit('unsupported dynamic Source0 argument: ' + arg)
    else:
        release.append(arg.rstrip('/'))
# Only the 1) branch is the test-build input, and it must be used by cp.
test = []
branch = re.search(r'\b1\)\s*.*?TESTSRC=\(([^)]*)\)', script)
if branch and has_testsrc:
    test = shlex.split(branch.group(1))

def covered(path, entries):
    path = path.removeprefix('./').rstrip('/')
    for entry in entries:
        entry = entry.removeprefix('./').rstrip('/')
        if path == entry or path.startswith(entry + '/'):
            return True
        if path.startswith('keys/%{') and entry.startswith('keys/%{'):
            return True
    return False

specs = sorted((root / 'packaging/rpm').glob('*.spec'))
if not specs:
    sys.exit('no RPM specs found')
missing = []
for spec in specs:
    text = re.sub(r'\\\s*\n\s*', ' ', spec.read_text())
    section = False
    conditions = []
    # Other specs use separately fetched upstream Source0, not this tree.
    own_tree = bool(re.search(r'^Source0:\s*%\{name\}-%\{version\}\.tar', text, re.M))
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        if re.match(r'%if\b', s):
            conditions.append(bool(re.search(r'%\{with\s+testseed\}', s)))
            continue
        if s.startswith('%else'):
            if conditions: conditions[-1] = False
            continue
        if s.startswith('%endif'):
            if conditions: conditions.pop()
            continue
        if re.match(r'^%(prep|build|install|check)\b', s):
            section = True
            continue
        if re.match(r'^%(?:files|description|package|changelog|post|pre|preun|postun|trigger\w*)\b', s):
            section = False
            continue
        if not section:
            continue
        # Remove comments; preserve quoted shell words and RPM macros.
        try:
            words = shlex.split(s, comments=True)
        except ValueError:
            words = s.split('#', 1)[0].split()
        for word in words:
            # Recognize known tree roots even in assignments and shell loops.
            for match in re.finditer(r'(?<![\w/])(?:\./)?(?:packaging|overlay|docs|scripts|keys|kickstart|testing)/[^\s;|&<>"\']+', word):
                path = match.group().rstrip('),')
                path = re.sub(r'/\.$', '', path)
                # Wildcards need their containing directory staged.
                path = re.split(r'[*?\[]', path)[0].rstrip('/')
                entries = test if any(conditions) else release
                if not covered(path, entries):
                    missing.append(f'{spec.name}: missing {path} ({"TESTSRC" if any(conditions) else "release Source0"})')
        # In the repository spec, cp/install source operands can also be
        # bare names. Ignore destinations, options, variables and generated
        # paths; bare sed/cat inputs are handled when they are LICENSE.
        if own_tree and words and words[0] in ('cp', 'install'):
            operands = [w for w in words[1:] if not w.startswith('-')]
            for path in operands[:-1]:
                if re.fullmatch(r'(?:\./)?[A-Za-z_][A-Za-z0-9_.-]*', path):
                    if not covered(path, test if any(conditions) else release):
                        missing.append(f'{spec.name}: missing {path}')
        if own_tree and re.search(r'\b(?:sed|cat)\b.*(?<![\w/.-])(?:\./)?LICENSE(?![\w/.-])', s):
            if not covered('LICENSE', test if any(conditions) else release):
                missing.append(f'{spec.name}: missing LICENSE')

if missing:
    print('\n'.join(sorted(set(missing))))
    sys.exit(1)
PY
}

if check_tree "$ROOT" >"$T/out" 2>&1; then
    ok "repository Source0 covers spec inputs"
else
    nok "repository Source0 coverage"; sed 's/^/      /' "$T/out"
fi
mkfix() {
    local dest="$1" entry="$2"
    mkdir -p "$dest/packaging/rpm" "$dest/scripts"
    cat > "$dest/packaging/rpm/example.spec" <<'SPEC'
%prep
sed -e 's/a/b/' packaging/rpm/missing-file.in > output
SPEC
    printf '%s\n' "(cd \"\$ROOT\" && cp -a --parents $entry \"\$stage/avalonos-\$VER/\")" > "$dest/scripts/build-rpms.sh"
}
mkfix "$T/missing" LICENSE
if check_tree "$T/missing" >"$T/out" 2>&1; then
    nok "missing input should fail"
elif grep -Fq 'packaging/rpm/missing-file.in' "$T/out"; then
    ok "missing input fails and names the path"
else
    nok "missing input failed without naming the path"; sed 's/^/      /' "$T/out"
fi
mkfix "$T/present" packaging/rpm
if check_tree "$T/present" >"$T/out" 2>&1; then
    ok "parent directory covers input"
else
    nok "parent directory should cover input"; sed 's/^/      /' "$T/out"
fi
echo "source0-coverage-test: $pass passed, $fails failed"
[ "$fails" -eq 0 ]
