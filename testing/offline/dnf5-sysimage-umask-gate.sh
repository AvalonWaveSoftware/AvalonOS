#!/usr/bin/env bash
# Offline gate for QA-045-M2 / m1l2 (re-scoped from h1-tests to assert (a) + (b)):
#  1. Verifies CIS umask hardening (027/077) is NOT weakened.
#  2. Scope (b): Verifies packaging/rpm/avalonos.spec %post software-center
#     repairs ONLY /usr/lib/sysimage/libdnf5 through a descriptor-stable
#     cd -P path (0755 on '.', 0644 on top-level regular files from one
#     find -P -xdev -maxdepth 1 -type f pass, chown -h only for those names,
#     no recursion, no -R, idempotent, logged, non-failing). Executes the
#     extracted scriptlet, including a symlink-substitution race, and checks
#     ownership with real chown only when the test itself is root.
#  3. Scope (a): Verifies sc-helper (core.rs + readonly.rs + lib.rs) keeps
#     helper umask 077 and applies umask 022 ONLY around /usr/bin/dnf5 spawns
#     via safe nix::sys::stat::umask save/restore under a mutex (no unsafe),
#     that every production spawn in those two files goes through that guard,
#     and avalonos-autoupdate.service keeps UMask=0022.
#  4. --negative-control also mutates copies (guard removed, extra spawn,
#     unguarded scriptlet command, repair commands without '|| :', symlink
#     guard removed) so a token-only pass fails.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
NEGATIVE=0

usage() {
    echo "usage: $0 [--root DIR] [--negative-control]" >&2
    exit 2
}

while (( $# )); do
    case $1 in
        --root)
            (( $# >= 2 )) || usage
            ROOT=$2
            shift 2
            ;;
        --negative-control)
            NEGATIVE=1
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            usage
            ;;
    esac
done

TMP=$(mktemp -d "${TMPDIR:-/tmp}/dnf5-sysimage-umask-gate.XXXXXXXX")
trap 'rm -rf -- "$TMP"' EXIT

if (( NEGATIVE )); then
    NC="$TMP/nc-repo"
    mkdir -p "$NC/overlay/etc/profile.d" \
             "$NC/overlay/usr/libexec/avalonos" \
             "$NC/packaging/rpm" \
             "$NC/rust/sc-helper/src" \
             "$NC/rust/sc-helper/data/systemd"
    printf 'umask 027\n' > "$NC/overlay/etc/profile.d/avalonos-umask.sh"
    cat > "$NC/overlay/usr/libexec/avalonos/cis-apply" <<'EOF'
#!/bin/bash
printf 'UMASK 027\n' > /dev/null
printf 'umask 027\n' > /dev/null
EOF
    printf '#!/usr/bin/env bash\numask 077\n' > "$NC/overlay/usr/libexec/avalonos/cis-firstscan"
    cat > "$NC/packaging/rpm/avalonos.spec" <<'EOF'
%post software-center
systemctl --global preset avalonos-polkit-agent.service >/dev/null 2>&1 || :
EOF
    printf '# empty\n' > "$NC/packaging/rpm/avalonos.rpmlintrc"
    cat > "$NC/rust/sc-helper/data/systemd/avalonos-autoupdate.service" <<'EOF'
[Service]
UMask=0027
EOF
    printf 'impl Runner for SystemRunner { fn run(&self) { Command::new(prog); } }\n' > "$NC/rust/sc-helper/src/core.rs"
    printf 'impl Runner for SystemRunner { fn output(&self) { Command::new(path); } }\n' > "$NC/rust/sc-helper/src/readonly.rs"
    printf 'pub fn run(_verbs: &[&str]) -> i32 { 0 }\n' > "$NC/rust/sc-helper/src/lib.rs"

    out="$TMP/nc.out"
    rc=0
    bash "$0" --root "$NC" >"$out" 2>&1 || rc=$?
    cat "$out"
    if ! (( rc != 0 )) \
        || ! grep -q '^FAIL: spec-post-repair-static ' "$out" \
        || ! grep -q '^FAIL: spec-post-repair-sim ' "$out" \
        || ! grep -q '^FAIL: rpmlintrc-post-filter ' "$out" \
        || ! grep -q '^FAIL: sc-helper-core-umask-022 ' "$out" \
        || ! grep -q '^FAIL: sc-helper-readonly-umask-022 ' "$out" \
        || ! grep -q '^FAIL: sc-helper-lib-umask-077 ' "$out" \
        || ! grep -q '^FAIL: autoupdate-service-umask-022 ' "$out"; then
        echo "FAIL: negative control 1 did not trigger all expected failures (rc=$rc)" >&2
        exit 1
    fi

    # Negative control 2: forbidden recursive chmod -R in %post software-center.
    NC2="$TMP/nc-recursive"
    cp -a "$NC" "$NC2"
    cat > "$NC2/packaging/rpm/avalonos.spec" <<'EOF'
%post software-center
if [ -d /usr/lib/sysimage/libdnf5 ] && [ ! -L /usr/lib/sysimage/libdnf5 ]; then
    chown -R root:root /usr/lib/sysimage/libdnf5 || :
    chmod 0755 /usr/lib/sysimage/libdnf5 || :
    find -P /usr/lib/sysimage/libdnf5 -maxdepth 1 -type f -exec chmod 0644 -- {} + || :
fi
EOF
    out2="$TMP/nc2.out"
    rc2=0
    bash "$0" --root "$NC2" >"$out2" 2>&1 || rc2=$?
    if ! (( rc2 != 0 )) || ! grep -q '^FAIL: spec-post-repair-static ' "$out2"; then
        cat "$out2"
        echo "FAIL: negative control 2 did not reject recursive chown -R (rc=$rc2)" >&2
        exit 1
    fi
    echo "PASS: negative control caught missing remediation, recursive flag, and non-022 helper umasks"

    copy_gate_tree() {
        local dest=$1
        mkdir -p "$dest/overlay/etc/profile.d" \
                 "$dest/overlay/usr/libexec/avalonos" \
                 "$dest/packaging/rpm" \
                 "$dest/rust/sc-helper/src" \
                 "$dest/rust/sc-helper/data/systemd"
        cp -a "$ROOT/overlay/etc/profile.d/avalonos-umask.sh" "$dest/overlay/etc/profile.d/"
        cp -a "$ROOT/overlay/usr/libexec/avalonos/cis-apply" "$dest/overlay/usr/libexec/avalonos/"
        cp -a "$ROOT/overlay/usr/libexec/avalonos/cis-firstscan" "$dest/overlay/usr/libexec/avalonos/"
        cp -a "$ROOT/packaging/rpm/avalonos.spec" "$dest/packaging/rpm/"
        cp -a "$ROOT/packaging/rpm/avalonos.rpmlintrc" "$dest/packaging/rpm/"
        cp -a "$ROOT/rust/sc-helper/data/systemd/avalonos-autoupdate.service" "$dest/rust/sc-helper/data/systemd/"
        cp -a "$ROOT/rust/sc-helper/src/core.rs" "$dest/rust/sc-helper/src/"
        cp -a "$ROOT/rust/sc-helper/src/readonly.rs" "$dest/rust/sc-helper/src/"
        cp -a "$ROOT/rust/sc-helper/src/lib.rs" "$dest/rust/sc-helper/src/"
    }
    expect_mutation() {
        local name=$1 dest=$2 pattern=$3
        local out="$TMP/${name}.out" rc=0
        bash "$0" --root "$dest" >"$out" 2>&1 || rc=$?
        if (( rc != 0 )) && grep -qE -- "$pattern" "$out"; then
            echo "PASS: mutation ${name}"
            return 0
        fi
        cat "$out"
        echo "FAIL: mutation ${name} did not fail as expected (rc=$rc)" >&2
        exit 1
    }

    BASE="$TMP/mut-base"
    copy_gate_tree "$BASE"
    base_out="$TMP/mut-base.out"
    base_rc=0
    bash "$0" --root "$BASE" >"$base_out" 2>&1 || base_rc=$?
    if (( base_rc != 0 )); then
        cat "$base_out"
        echo "FAIL: unmutated copy did not pass (rc=$base_rc)" >&2
        exit 1
    fi
    echo "PASS: unmutated copy passed"

    GUARD="$TMP/mut-guard"
    copy_gate_tree "$GUARD"
    python3 - "$GUARD/rust/sc-helper/src/core.rs" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = "    let _guard = child_umask(prog).map(UmaskGuard::set);\n"
if old not in text:
    raise SystemExit("guard line missing")
path.write_text(text.replace(old, "", 1), encoding="utf-8")
PY
    expect_mutation guard-removed "$GUARD" "spec-check: umask guard not held across spawn"

    SPAWN="$TMP/mut-spawn"
    copy_gate_tree "$SPAWN"
    python3 - "$SPAWN/rust/sc-helper/src/core.rs" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
needle = "#[cfg(test)]"
insert = "fn unguarded_extra_spawn() { let _ = std::process::Command::new(\"/bin/true\").spawn(); }\n"
if needle not in text:
    raise SystemExit("cfg(test) missing")
path.write_text(text.replace(needle, insert + needle, 1), encoding="utf-8")
PY
    expect_mutation unguarded-spawn "$SPAWN" "spec-check: unguarded spawn"

    TOUCH="$TMP/mut-touch"
    copy_gate_tree "$TOUCH"
    python3 - "$TOUCH/packaging/rpm/avalonos.spec" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
needle = "if test -d /usr/lib/sysimage/libdnf5"
insert = "touch /usr/lib/sysimage/libdnf5/extra || :\n"
if needle not in text:
    raise SystemExit("scriptlet if missing")
path.write_text(text.replace(needle, insert + needle, 1), encoding="utf-8")
PY
    expect_mutation unguarded-command "$TOUCH" "spec-check: unguarded command: touch"

    FALLBACK="$TMP/mut-fallback"
    copy_gate_tree "$FALLBACK"
    python3 - "$FALLBACK/packaging/rpm/avalonos.spec" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
if "|| :" not in text:
    raise SystemExit("fallback token missing")
path.write_text(text.replace("|| :", "|| true"), encoding="utf-8")
PY
    expect_mutation missing-fallback "$FALLBACK" "repair command missing '\\|\\| :'"

    SYMLINK_GUARD="$TMP/mut-symlink-guard"
    copy_gate_tree "$SYMLINK_GUARD"
    python3 - "$SYMLINK_GUARD/packaging/rpm/avalonos.spec" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = " && test ! -L /usr/lib/sysimage/libdnf5"
if old not in text:
    raise SystemExit("symlink guard missing")
path.write_text(text.replace(old, "", 1), encoding="utf-8")
PY
    expect_mutation symlink-guard-removed "$SYMLINK_GUARD" "spec-check: missing non-symlink guard"
    exit 0
fi

ok=0
fail=0
pass() { printf 'ok: %s\n' "$*"; ok=$((ok + 1)); }
nok()  { printf 'FAIL: %s\n' "$*"; fail=$((fail + 1)); }

# --- 1. CIS hardening must stay intact (never weaken umask 027 / 077) ---
UMASK_SH="$ROOT/overlay/etc/profile.d/avalonos-umask.sh"
CIS_APPLY="$ROOT/overlay/usr/libexec/avalonos/cis-apply"
CIS_FIRSTSCAN="$ROOT/overlay/usr/libexec/avalonos/cis-firstscan"

cis_umask=$(awk '/^[[:space:]]*umask[[:space:]]+[0-7]+/{u=$2} END{print u}' "$UMASK_SH" 2>/dev/null || true)
if [[ $cis_umask == "027" ]]; then
    pass "cis-profile-umask overlay/etc/profile.d/avalonos-umask.sh keeps umask 027"
else
    nok "cis-profile-umask expected umask 027 in $UMASK_SH, got '${cis_umask:-missing}'"
fi

if [[ -f $CIS_APPLY ]] && grep -q 'UMASK 027' "$CIS_APPLY" && grep -q 'umask 027' "$CIS_APPLY"; then
    pass "cis-apply-umask cis-apply keeps UMASK 027 and umask 027"
else
    nok "cis-apply-umask cis-apply missing UMASK 027 / umask 027"
fi

if [[ -f $CIS_FIRSTSCAN ]] && grep -Eq '^[[:space:]]*umask[[:space:]]+077\b' "$CIS_FIRSTSCAN"; then
    pass "cis-firstscan-umask cis-firstscan keeps umask 077"
else
    nok "cis-firstscan-umask cis-firstscan missing umask 077"
fi

# --- 2. Scope (b): RPM %post/%posttrans software-center repair for /usr/lib/sysimage/libdnf5 ONLY ---
SPEC="$ROOT/packaging/rpm/avalonos.spec"
SCRIPTLET_FILE="$TMP/post-software-center.sh"

if [[ -f $SPEC ]] && python3 - "$SPEC" "$SCRIPTLET_FILE" <<'PY'
import re, sys

spec_path, out_path = sys.argv[1], sys.argv[2]
lines = open(spec_path, encoding="utf-8").read().splitlines()

body = []
in_sec = False
for raw in lines:
    s = raw.strip()
    if re.match(r"^%(?:post|posttrans)\s+software-center(?:\s|$)", s):
        in_sec = True
        continue
    if in_sec and re.match(r"^%(?:prep|build|install|check|files|description|package|changelog|pre|post|preun|postun|pretrans|posttrans|trigger\w*|transfiletrigger\w*)\b", s):
        in_sec = False
        continue
    if in_sec:
        body.append(raw)

script = "\n".join(body)
open(out_path, "w", encoding="utf-8").write(script + "\n")

def strip_comment(line):
    out = []
    i = 0
    quote = None
    while i < len(line):
        c = line[i]
        if quote:
            out.append(c)
            if c == quote and quote == "'":
                quote = None
            elif c == quote and quote == '"':
                quote = None
            elif c == "\\" and quote == '"' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            i += 1
            continue
        if c in "'\"":
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "#":
            break
        out.append(c)
        i += 1
    return "".join(out)

code = "\n".join(strip_comment(ln) for ln in body)
masked = []
i = 0
quote = None
while i < len(code):
    c = code[i]
    if quote:
        if c == quote:
            quote = None
            masked.append(" ")
        elif c == "\\" and quote == '"' and i + 1 < len(code):
            masked.append("  ")
            i += 2
            continue
        else:
            masked.append("\n" if c == "\n" else " ")
        i += 1
        continue
    if c in "'\"":
        quote = c
        masked.append(" ")
        i += 1
        continue
    masked.append(c)
    i += 1
masked = "".join(masked)

errs = []
if not code.strip():
    errs.append("no %post/%posttrans software-center scriptlet found")
if "/usr/lib/sysimage/libdnf5" not in code:
    errs.append("missing /usr/lib/sysimage/libdnf5 target")
if re.search(r"/var/lib/dnf\b", code):
    errs.append("must not touch /var/lib/dnf")
for m in re.finditer(r"/usr/lib/sysimage/\S+", code):
    tok = m.group(0).rstrip("'\";)")
    if tok != "/usr/lib/sysimage/libdnf5":
        errs.append(f"unexpected sysimage target: {tok}")
guard = re.search(r"(?:test\s+!\s+-L|\[\s*!\s+-L)\s+/usr/lib/sysimage/libdnf5\b", code)
if not guard:
    errs.append("spec-check: missing non-symlink guard")
if re.search(r"\b(?:chmod|chown)\b[^\n]*(?:\s-[A-Za-z]*R\b|--recursive\b)", code):
    errs.append("forbidden recursive chmod/chown (-R)")
if re.search(r"\bfind\b[^\n]*(?:\s-L\b|\s-H\b)", code):
    errs.append("forbidden symlink-following find flag (-L/-H)")
cd = re.search(r"\bcd\s+-P\s+--\s+/usr/lib/sysimage/libdnf5\b", code)
chmod_dir = re.search(r"\bchmod\s+0?755\s+--\s+\.(?:\s|$)", code)
if not cd:
    errs.append("missing cd -P -- /usr/lib/sysimage/libdnf5")
elif not chmod_dir or cd.start() > chmod_dir.start():
    errs.append("cd -P must precede chmod of '.'")
if not chmod_dir:
    errs.append("missing chmod 0755 -- .")
if not re.search(r"\bchown\s+-h\s+root:root\s+--\s+\.", code):
    errs.append("missing chown -h root:root -- .")
if not re.search(r"\bfind\s+-P\s+\.\s+-xdev\s+-maxdepth\s+1\s+-type\s+f\s+!\s+-perm\s+0?644\s+-exec\s+chmod\s+0?644\b", code):
    errs.append("missing single-pass find -P . -xdev -maxdepth 1 -type f ! -perm 0644 -exec chmod 0644")
if len(re.findall(r"\bfind\s+-P\s+\.\s+-xdev\s+-maxdepth\s+1\s+-type\s+f\b", code)) < 2:
    errs.append("missing second find -P . -xdev -maxdepth 1 -type f for relative chown")
if "stat -c '%u:%g'" not in code and 'stat -c "%u:%g"' not in code:
    errs.append("missing stat -c %u:%g")
for m in re.finditer(r"\bchmod\s+(?:-[A-Za-z]+\s+)*0?([0-7]{3,4})\b", code):
    mode = int(m.group(1), 8)
    if mode & 0o022:
        errs.append(f"group/world-writable mode {m.group(1)}")
if re.search(r"\bchmod\b[^\n]*[goa]\+w", code):
    errs.append("symbolic group/world-writable chmod")
if "logger" not in code or ">&2" not in code:
    errs.append("scriptlet must log failures")

span = None
if guard:
    starts = [m.start() for m in re.finditer(r"\bif\b", code) if m.start() < guard.start()]
    if starts:
        start = starts[-1]
        depth = 0
        for m in re.finditer(r"\b(if|fi)\b", code[start:]):
            depth += 1 if m.group(1) == "if" else -1
            if depth == 0:
                span = (start, start + m.end())
                break
    if span is None:
        errs.append("spec-check: missing non-symlink guard")

allowed_inside = {"test", "cd", "chown", "chmod", "find", "stat", "echo", "logger", "read", "set", "exit", "continue", ":", "[", "true", "false"}
keywords = {"if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "in", "{", "}", "!", "[[", "]]"}
token_re = re.compile(r"&&|\|\||>>|>&|>|<|\(|\)|\{|\}|;|\n|[^\s;&|<>(){}]+")
tokens = list(token_re.finditer(masked))
expect = True
commands = []
idx = 0
while idx < len(tokens):
    tok = tokens[idx]
    text = tok.group(0)
    pos = tok.start()
    if text in ("&&", "||", ";", "\n", "|", "(", "{", "if", "while", "until", "then", "do", "else", "elif"):
        expect = True
        idx += 1
        continue
    if text in (")", "}", "fi", "done", "esac"):
        expect = False
        idx += 1
        continue
    if text in (">", ">>", "<", ">&") or text.startswith(">") or (len(text) > 1 and text[0].isdigit() and ">" in text):
        idx += 1
        if idx < len(tokens) and tokens[idx].group(0) not in ("&&", "||", ";", "\n", "|"):
            idx += 1
        continue
    if expect:
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", text) and not text.startswith("$"):
            idx += 1
            continue
        if text not in keywords:
            commands.append((text, pos))
        expect = False
    idx += 1

def in_span(pos):
    return span is not None and span[0] <= pos < span[1]

for name, pos in commands:
    inside = in_span(pos)
    if name in ("chmod", "chown", "find") and not inside:
        errs.append(f"spec-check: unguarded command: {name}")
    elif not inside and name not in ("systemctl", ":"):
        errs.append(f"spec-check: unguarded command: {name}")
    elif inside and name not in allowed_inside:
        errs.append(f"spec-check: unguarded command: {name}")

for m in re.finditer(r"\b(chmod|chown|find)\b", masked):
    if span is not None and not in_span(m.start()):
        continue
    depth = 0
    j = m.end()
    found = False
    while j < len(masked):
        if masked.startswith("|| :", j) or masked.startswith("||:", j):
            found = True
            break
        ch = masked[j]
        if ch == "{":
            depth += 1
        elif ch == "}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "\n" and depth == 0:
            break
        j += 1
    if not found:
        errs.append("repair command missing '|| :'")
        break

# chmod/chown/find arguments must not name the absolute directory (echo text is quoted).
for m in re.finditer(r"\b(chmod|chown|find)\b", masked):
    window = masked[m.end():m.end() + 240]
    window = re.split(r"\n|\|\||&&|;", window, maxsplit=1)[0]
    if "/usr/lib/sysimage/libdnf5" in window:
        errs.append("chmod/chown/find must use the descriptor-stable relative path")
        break

if errs:
    for e in errs:
        print(f"spec-check: {e}" if not e.startswith("spec-check:") else e, file=sys.stderr)
    sys.exit(1)
PY
then
    pass "spec-post-repair-static %post software-center strictly repairs /usr/lib/sysimage/libdnf5 (non-recursive, no symlinks, logged)"
else
    nok "spec-post-repair-static %post software-center failed static scope/safety checks"
fi

# GNU stat -c on Fedora; fall back to BSD stat -f so a missing -c does not abort under set -e.
mode_of() {
    local m
    m=$(stat -c '%a' -- "$1" 2>/dev/null || true)
    if [[ -z $m ]]; then
        m=$(stat -f '%OLp' -- "$1" 2>/dev/null || true)
    fi
    printf '%s\n' "$m"
}
owner_of() {
    local o u g
    o=$(stat -c '%u:%g' -- "$1" 2>/dev/null || true)
    if [[ -z $o ]]; then
        u=$(stat -f '%u' -- "$1" 2>/dev/null || true)
        g=$(stat -f '%g' -- "$1" 2>/dev/null || true)
        if [[ -n $u && -n $g ]]; then
            o="${u}:${g}"
        fi
    fi
    printf '%s\n' "$o"
}
map_script() {
    python3 - "$1" "$2" "$3" <<'PY'
import sys
src, dst, root = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(src, encoding="utf-8").read()
text = text.replace("/usr/lib/sysimage/libdnf5", root + "/usr/lib/sysimage/libdnf5")
open(dst, "w", encoding="utf-8").write(text)
PY
}

# Execute the extracted %post software-center scriptlet against a synthetic sysroot
# with stubbed chown/systemctl/logger to verify exact runtime behavior and idempotency.
SYSROOT="$TMP/sysroot"
STATE_DIR="$SYSROOT/usr/lib/sysimage/libdnf5"
OTHER_DIR="$SYSROOT/usr/lib/sysimage/other"
OUTSIDE_DIR="$SYSROOT/outside"
STUB_BIN="$TMP/stub-bin"
CHOWN_LOG="$TMP/chown.log"
mkdir -p "$STUB_BIN" "$OUTSIDE_DIR" "$OTHER_DIR"
: > "$CHOWN_LOG"

cat > "$STUB_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "$STUB_BIN/logger" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "$STUB_BIN/chown" <<EOF
#!/usr/bin/env bash
printf 'cwd=%s args=%s\n' "\$(pwd -P)" "\$*" >> "$CHOWN_LOG"
exit 0
EOF
chmod 0755 "$STUB_BIN/systemctl" "$STUB_BIN/logger" "$STUB_BIN/chown"

sim_umask="${cis_umask:-027}"
(
    umask "$sim_umask"
    mkdir -p "$STATE_DIR"
    printf 'version = "1.0"\n' > "$STATE_DIR/packages.toml"
    printf 'version = "1.0"\n' > "$STATE_DIR/system.toml"
)
mkdir -p "$STATE_DIR/subdir"
chmod 0700 "$STATE_DIR/subdir"
printf 'nested = true\n' > "$STATE_DIR/subdir/nested.toml"
chmod 0600 "$STATE_DIR/subdir/nested.toml"
printf 'other = true\n' > "$OTHER_DIR/keep.txt"
chmod 0600 "$OTHER_DIR/keep.txt"
printf 'secret = true\n' > "$OUTSIDE_DIR/secret.txt"
chmod 0600 "$OUTSIDE_DIR/secret.txt"
ln -s "$OUTSIDE_DIR/secret.txt" "$STATE_DIR/link.toml"
# Root-created files are already 0:0, so the script would skip chown. Move them
# off root first so the stub records the relative chown the repair actually issues.
if [[ $(id -u) -eq 0 ]]; then
    chown 1:1 "$STATE_DIR" "$STATE_DIR/packages.toml" "$STATE_DIR/system.toml"
fi

pre_dir_mode=$(mode_of "$STATE_DIR")
pre_file_mode=$(mode_of "$STATE_DIR/packages.toml")
if [[ -z $pre_dir_mode || -z $pre_file_mode ]]; then
    nok "repro-under-cis-umask stat mode unavailable for $STATE_DIR"
elif [[ $pre_dir_mode == "750" && $pre_file_mode == "640" ]]; then
    pass "repro-under-cis-umask simulated dnf5 write under umask $sim_umask produced $pre_dir_mode/$pre_file_mode"
else
    nok "repro-under-cis-umask unexpected baseline modes $pre_dir_mode/$pre_file_mode under umask $sim_umask"
fi

MAPPED_SCRIPT="$TMP/post-mapped.sh"
if [[ -s $SCRIPTLET_FILE ]]; then
    map_script "$SCRIPTLET_FILE" "$MAPPED_SCRIPT" "$SYSROOT"
    sim_rc=0
    PATH="$STUB_BIN:$PATH" bash "$MAPPED_SCRIPT" >/dev/null 2>&1 || sim_rc=$?
    sim_rc2=0
    PATH="$STUB_BIN:$PATH" bash "$MAPPED_SCRIPT" >/dev/null 2>&1 || sim_rc2=$?

    post_dir_mode=$(mode_of "$STATE_DIR")
    post_pkg_mode=$(mode_of "$STATE_DIR/packages.toml")
    post_sys_mode=$(mode_of "$STATE_DIR/system.toml")
    nested_mode=$(mode_of "$STATE_DIR/subdir/nested.toml")
    other_mode=$(mode_of "$OTHER_DIR/keep.txt")
    outside_mode=$(mode_of "$OUTSIDE_DIR/secret.txt")

    if [[ -z $post_dir_mode || -z $post_pkg_mode || -z $post_sys_mode || -z $nested_mode || -z $other_mode || -z $outside_mode ]]; then
        nok "spec-post-repair-sim stat mode unavailable"
    elif (( sim_rc == 0 && sim_rc2 == 0 )) \
        && [[ $post_dir_mode == "755" && $post_pkg_mode == "644" && $post_sys_mode == "644" ]] \
        && [[ $nested_mode == "600" && $other_mode == "600" && $outside_mode == "600" ]] \
        && grep -Fq "cwd=$STATE_DIR" "$CHOWN_LOG" \
        && grep -Eq -- 'args=-h root:root -- \.$' "$CHOWN_LOG" \
        && grep -F './packages.toml' "$CHOWN_LOG" | grep -Fq -- '-h' \
        && grep -F './system.toml' "$CHOWN_LOG" | grep -Fq -- '-h' \
        && ! grep -Fq "link.toml" "$CHOWN_LOG" \
        && ! grep -Fq "secret.txt" "$CHOWN_LOG" \
        && ! grep -Fq "nested.toml" "$CHOWN_LOG" \
        && ! grep -Fq "keep.txt" "$CHOWN_LOG"; then
        pass "spec-post-repair-sim %post repair sets 0755/0644 idempotently without recursion or symlink following"
    else
        nok "spec-post-repair-sim unexpected result rc=$sim_rc/$sim_rc2 dir=$post_dir_mode pkg=$post_pkg_mode sys=$post_sys_mode nested=$nested_mode other=$other_mode outside=$outside_mode"
    fi

    # Symlink directory test: if /usr/lib/sysimage/libdnf5 is a symlink, must be skipped.
    SYM_ROOT="$TMP/symroot"
    mkdir -p "$SYM_ROOT/usr/lib/sysimage" "$SYM_ROOT/real"
    chmod 0700 "$SYM_ROOT/real"
    printf 'x\n' > "$SYM_ROOT/real/packages.toml"
    chmod 0600 "$SYM_ROOT/real/packages.toml"
    ln -s "$SYM_ROOT/real" "$SYM_ROOT/usr/lib/sysimage/libdnf5"
    SYM_SCRIPT="$TMP/post-sym.sh"
    map_script "$SCRIPTLET_FILE" "$SYM_SCRIPT" "$SYM_ROOT"
    PATH="$STUB_BIN:$PATH" bash "$SYM_SCRIPT" >/dev/null 2>&1 || true
    sym_dir_mode=$(mode_of "$SYM_ROOT/real")
    sym_file_mode=$(mode_of "$SYM_ROOT/real/packages.toml")
    if [[ -z $sym_dir_mode || -z $sym_file_mode ]]; then
        nok "spec-post-repair-symlink-dir stat mode unavailable"
    elif [[ $sym_dir_mode == "700" && $sym_file_mode == "600" ]]; then
        pass "spec-post-repair-symlink-dir symlink /usr/lib/sysimage/libdnf5 is left untouched"
    else
        nok "spec-post-repair-symlink-dir symlink /usr/lib/sysimage/libdnf5 was followed"
    fi

    # Swap the directory for a symlink on the first chmod. After cd -P, '.' stays
    # the original inode, so the repair must not chmod the symlink target.
    RACE_ROOT="$TMP/race-root"
    RACE_STATE="$RACE_ROOT/usr/lib/sysimage/libdnf5"
    RACE_OUT="$RACE_ROOT/outside"
    RACE_BIN="$TMP/race-bin"
    RACE_LOG="$TMP/race-chown.log"
    RACE_FLAG="$TMP/race-swapped"
    mkdir -p "$RACE_BIN" "$RACE_OUT" "$(dirname "$RACE_STATE")"
    chmod 0700 "$RACE_OUT"
    printf 'secret\n' > "$RACE_OUT/secret.txt"
    chmod 0600 "$RACE_OUT/secret.txt"
    REAL_CHMOD=$(command -v chmod)
    REAL_CHOWN=$(command -v chown)
    secret_mode_before=$(mode_of "$RACE_OUT/secret.txt")
    secret_owner_before=$(owner_of "$RACE_OUT/secret.txt")
    outside_mode_before=$(mode_of "$RACE_OUT")
    (
        umask 027
        mkdir -p "$RACE_STATE"
        printf 'version = "1.0"\n' > "$RACE_STATE/packages.toml"
        printf 'version = "1.0"\n' > "$RACE_STATE/system.toml"
    )
    mkdir -p "$RACE_STATE/subdir"
    printf 'nested\n' > "$RACE_STATE/subdir/nested.toml"
    chmod 0600 "$RACE_STATE/subdir/nested.toml"
    ln -s "$RACE_OUT/secret.txt" "$RACE_STATE/link.toml"
    if [[ $(id -u) -eq 0 ]]; then
        "$REAL_CHOWN" 1:1 "$RACE_STATE/packages.toml" "$RACE_STATE/system.toml"
    fi
    cat > "$RACE_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    cat > "$RACE_BIN/logger" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    cat > "$RACE_BIN/chmod" <<EOF
#!/usr/bin/env bash
if [[ ! -e "$RACE_FLAG" && -d "$RACE_STATE" && ! -L "$RACE_STATE" ]]; then
  mv -- "$RACE_STATE" "$RACE_STATE.held"
  ln -s "$RACE_OUT" "$RACE_STATE"
  : > "$RACE_FLAG"
fi
exec "$REAL_CHMOD" "\$@"
EOF
    cat > "$RACE_BIN/chown" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$RACE_LOG"
has_h=0
for arg in "\$@"; do
  [[ \$arg == -h ]] && has_h=1
done
for arg in "\$@"; do
  case \$arg in
    -*|root:root|.) continue ;;
    ./*)
      if [[ -f \$arg && ! -L \$arg ]]; then
        mv -- "\$arg" "\$arg.real"
        ln -s "$RACE_OUT/secret.txt" "\$arg"
      fi
      ;;
  esac
done
if (( has_h )); then
  printf 'nofollow\n' >> "$RACE_LOG"
  if [[ \$(id -u) -eq 0 ]]; then
    exec "$REAL_CHOWN" "\$@"
  fi
  exit 0
fi
printf 'followed\n' >> "$RACE_LOG"
exit 0
EOF
    chmod 0755 "$RACE_BIN/systemctl" "$RACE_BIN/logger" "$RACE_BIN/chmod" "$RACE_BIN/chown"
    : > "$RACE_LOG"
    RACE_SCRIPT="$TMP/post-race.sh"
    map_script "$SCRIPTLET_FILE" "$RACE_SCRIPT" "$RACE_ROOT"
    race_rc=0
    PATH="$RACE_BIN:$PATH" bash "$RACE_SCRIPT" >/dev/null 2>"$TMP/race.err" || race_rc=$?
    held_mode=$(mode_of "$RACE_STATE.held")
    pkg_real=$(mode_of "$RACE_STATE.held/packages.toml.real")
    sys_real=$(mode_of "$RACE_STATE.held/system.toml.real")
    race_nested=$(mode_of "$RACE_STATE.held/subdir/nested.toml")
    outside_mode_after=$(mode_of "$RACE_OUT")
    secret_mode_after=$(mode_of "$RACE_OUT/secret.txt")
    secret_owner_after=$(owner_of "$RACE_OUT/secret.txt")
    if [[ -z $held_mode || -z $pkg_real || -z $sys_real || -z $secret_mode_after || -z $secret_owner_after ]]; then
        nok "spec-post-repair-symlink-swap stat mode or owner unavailable"
    elif (( race_rc == 0 )) \
        && [[ -L $RACE_STATE && -d $RACE_STATE.held && ! -L $RACE_STATE.held ]] \
        && [[ $held_mode == "755" && $pkg_real == "644" && $sys_real == "644" && $race_nested == "600" ]] \
        && [[ $outside_mode_after == "$outside_mode_before" && $secret_mode_after == "$secret_mode_before" && $secret_owner_after == "$secret_owner_before" ]] \
        && grep -Fq 'nofollow' "$RACE_LOG" \
        && ! grep -Eq '(^|[^[:alnum:]_])followed([^[:alnum:]_]|$)' "$RACE_LOG" \
        && grep -F './packages.toml' "$RACE_LOG" | grep -Fq -- '-h' \
        && grep -F './system.toml' "$RACE_LOG" | grep -Fq -- '-h' \
        && ! grep -Fq 'link.toml' "$RACE_LOG" \
        && ! grep -Fq 'nested.toml' "$RACE_LOG" \
        && ! grep -Fq 'secret.txt' "$RACE_LOG"; then
        pass "spec-post-repair-symlink-swap cd -P repair does not follow a substituted directory or file symlink"
    else
        nok "spec-post-repair-symlink-swap rc=$race_rc held=$held_mode pkg=$pkg_real sys=$sys_real nested=$race_nested outside=$outside_mode_after/$outside_mode_before secret=$secret_mode_after/$secret_mode_before owner=$secret_owner_after/$secret_owner_before"
    fi

    # A failing chmod must be logged and must not fail the transaction.
    FAIL_ROOT="$TMP/fail-root"
    FAIL_STATE="$FAIL_ROOT/usr/lib/sysimage/libdnf5"
    FAIL_BIN="$TMP/fail-bin"
    mkdir -p "$FAIL_BIN" "$FAIL_STATE"
    printf 'x\n' > "$FAIL_STATE/packages.toml"
    cat > "$FAIL_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    cat > "$FAIL_BIN/logger" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    cat > "$FAIL_BIN/chown" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    cat > "$FAIL_BIN/chmod" <<'EOF'
#!/usr/bin/env bash
echo chmod-injected-failure >&2
exit 1
EOF
    chmod 0755 "$FAIL_BIN/systemctl" "$FAIL_BIN/logger" "$FAIL_BIN/chown" "$FAIL_BIN/chmod"
    FAIL_SCRIPT="$TMP/post-fail.sh"
    map_script "$SCRIPTLET_FILE" "$FAIL_SCRIPT" "$FAIL_ROOT"
    fail_rc=0
    PATH="$FAIL_BIN:$PATH" bash "$FAIL_SCRIPT" >/dev/null 2>"$TMP/fail.err" || fail_rc=$?
    if (( fail_rc == 0 )) && grep -q 'failed to chmod' "$TMP/fail.err"; then
        pass "spec-post-repair-chmod-failure repair logs chmod failure and still exits 0"
    else
        nok "spec-post-repair-chmod-failure rc=$fail_rc stderr=$(tr '\n' ' ' < "$TMP/fail.err")"
    fi

    if [[ $(id -u) -eq 0 ]]; then
        OWN_ROOT="$TMP/own-root"
        OWN_STATE="$OWN_ROOT/usr/lib/sysimage/libdnf5"
        OWN_BIN="$TMP/own-bin"
        mkdir -p "$OWN_BIN" "$OWN_STATE"
        printf 'version = "1.0"\n' > "$OWN_STATE/packages.toml"
        printf 'version = "1.0"\n' > "$OWN_STATE/system.toml"
        "$REAL_CHOWN" 1:1 "$OWN_STATE" "$OWN_STATE/packages.toml" "$OWN_STATE/system.toml"
        cat > "$OWN_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
        cat > "$OWN_BIN/logger" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
        chmod 0755 "$OWN_BIN/systemctl" "$OWN_BIN/logger"
        OWN_SCRIPT="$TMP/post-own.sh"
        map_script "$SCRIPTLET_FILE" "$OWN_SCRIPT" "$OWN_ROOT"
        own_rc=0
        PATH="$OWN_BIN:$PATH" bash "$OWN_SCRIPT" >/dev/null 2>&1 || own_rc=$?
        own_dir=$(owner_of "$OWN_STATE")
        own_pkg=$(owner_of "$OWN_STATE/packages.toml")
        own_sys=$(owner_of "$OWN_STATE/system.toml")
        own_dir_mode=$(mode_of "$OWN_STATE")
        own_pkg_mode=$(mode_of "$OWN_STATE/packages.toml")
        if [[ -z $own_dir || -z $own_pkg || -z $own_sys ]]; then
            nok "spec-post-repair-owner stat owner unavailable"
        elif (( own_rc == 0 )) && [[ $own_dir == "0:0" && $own_pkg == "0:0" && $own_sys == "0:0" && $own_dir_mode == "755" && $own_pkg_mode == "644" ]]; then
            pass "spec-post-repair-owner real chown as root restores root:root"
        else
            nok "spec-post-repair-owner rc=$own_rc dir=$own_dir pkg=$own_pkg sys=$own_sys modes=$own_dir_mode/$own_pkg_mode"
        fi
    else
        echo "skip: real ownership checks require root (uid=$(id -u))"
        pass "spec-post-repair-owner skipped real ownership checks (uid=$(id -u))"
    fi
else
    nok "spec-post-repair-sim missing extracted scriptlet"
fi

RPMLINTRC="$ROOT/packaging/rpm/avalonos.rpmlintrc"
if [[ -f $RPMLINTRC ]] && grep -Eq 'avalonos-software-center.*dangerous-command-in-%post' "$RPMLINTRC"; then
    pass "rpmlintrc-post-filter avalonos.rpmlintrc filters expected %post chown/chmod warning"
else
    nok "rpmlintrc-post-filter avalonos.rpmlintrc missing %post chown/chmod filter for avalonos-software-center"
fi

# --- 3. Scope (a): Privileged helpers keep umask 077 and apply 022 ONLY to /usr/bin/dnf5 spawns ---
AUTOUPDATE_SVC="$ROOT/rust/sc-helper/data/systemd/avalonos-autoupdate.service"
if [[ -f $AUTOUPDATE_SVC ]] && grep -Eq '^[[:space:]]*UMask=0*22[[:space:]]*$' "$AUTOUPDATE_SVC"; then
    pass "autoupdate-service-umask-022 avalonos-autoupdate.service sets UMask=0022"
else
    nok "autoupdate-service-umask-022 avalonos-autoupdate.service missing UMask=0022"
fi

check_spawn_guard() {
    local src=$1 marker=$2
    python3 - "$src" "$marker" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
marker = sys.argv[2]
prod = re.split(r"(?m)^\s*#\[cfg\(test\)\]", text, maxsplit=1)[0]
errs = []
if "nix::sys::stat::" not in prod: errs.append("missing nix::sys::stat")
if not re.search(r"\bMutex\b", prod): errs.append("missing Mutex")
if not re.search(r"impl\s+Drop\s+for\s+UmaskGuard", prod): errs.append("missing UmaskGuard Drop")
if marker == "DNF5":
    if not re.search(r"\bprog\s*==\s*DNF5\b", prod): errs.append("missing DNF5 umask condition")
    if not re.search(r"umask\s*\([^)]*(?:S_IRWXG\s*\|\s*(?:Mode::)?S_IRWXO|S_IRWXO\s*\|\s*(?:Mode::)?S_IRWXG|0o0?77)", prod): errs.append("missing 077")
else:
    if not re.search(r"\bpath\s*==\s*paths::DNF\b", prod): errs.append("missing paths::DNF umask condition")
if not re.search(r"(?:S_IWGRP\s*\|\s*(?:Mode::)?S_IWOTH|S_IWOTH\s*\|\s*(?:Mode::)?S_IWGRP|0o0?22)", prod): errs.append("missing 022")
if "pre_exec" in prod: errs.append("pre_exec")
if re.search(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)", prod): errs.append("unsafe")
body_m = re.search(r"fn spawn_with_umask\b.*?^\}", prod, re.S | re.M)
body = body_m.group(0) if body_m else ""
drop = re.search(r"impl Drop for UmaskGuard\b.*?^\}", prod, re.S | re.M)
child = re.search(r"fn child_umask\b.*?^\}", prod, re.S | re.M)
order_ok = False
if body:
    i1 = body.find("SPAWN_UMASK_LOCK")
    i2 = body.find(".lock()", i1 if i1 >= 0 else 0)
    i3 = body.find("UmaskGuard::set", i2 if i2 >= 0 else 0)
    i4 = body.find(".spawn()", i3 if i3 >= 0 else 0)
    order_ok = i1 >= 0 and i2 > i1 and i3 > i2 and i4 > i3 and "child_umask(" in body
child_ok = bool(child) and (("DNF5" in child.group(0)) if marker == "DNF5" else ("paths::DNF" in child.group(0)))
if not order_ok or not drop or "umask(self.0)" not in drop.group(0) or not child_ok:
    errs.append("spec-check: umask guard not held across spawn")
spawns = len(re.findall(r"\.spawn\(\)", prod))
spawns_in = len(re.findall(r"\.spawn\(\)", body))
news = len(re.findall(r"Command::new\(", prod))
calls = len(re.findall(r"(?<!fn )spawn_with_umask\(", prod))
if not body or spawns != spawns_in or spawns < 1 or news != calls or calls < 1:
    errs.append("spec-check: unguarded spawn")
if errs:
    for e in errs:
        print(e, file=sys.stderr)
    sys.exit(1)
PY
}

SC_CORE="$ROOT/rust/sc-helper/src/core.rs"
if [[ -f $SC_CORE ]] && check_spawn_guard "$SC_CORE" DNF5; then
    pass "sc-helper-core-umask-022 rust/sc-helper/src/core.rs keeps 077 and sets 022 only for DNF5 under Mutex (no unsafe)"
else
    nok "sc-helper-core-umask-022 rust/sc-helper/src/core.rs missing scoped mutex-guarded 022 for DNF5 / 077 helper umask"
fi

SC_READONLY="$ROOT/rust/sc-helper/src/readonly.rs"
if [[ -f $SC_READONLY ]] && check_spawn_guard "$SC_READONLY" paths::DNF; then
    pass "sc-helper-readonly-umask-022 rust/sc-helper/src/readonly.rs sets 022 only for paths::DNF under Mutex (no unsafe)"
else
    nok "sc-helper-readonly-umask-022 rust/sc-helper/src/readonly.rs missing scoped mutex-guarded 022 for paths::DNF"
fi

SC_LIB="$ROOT/rust/sc-helper/src/lib.rs"
if [[ -f $SC_LIB ]] && python3 - "$SC_LIB" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
prod = re.split(r"(?m)^\s*#\[cfg\(test\)\]", text, maxsplit=1)[0]
ok = bool(re.search(r"umask\s*\([^)]*(?:S_IRWXG\s*\|\s*(?:Mode::|nix::sys::stat::Mode::)?S_IRWXO|S_IRWXO\s*\|\s*(?:Mode::|nix::sys::stat::Mode::)?S_IRWXG|0o0?77)", prod))
sys.exit(0 if ok else 1)
PY
then
    pass "sc-helper-lib-umask-077 rust/sc-helper/src/lib.rs keeps helper umask 077"
else
    nok "sc-helper-lib-umask-077 rust/sc-helper/src/lib.rs missing helper umask 077"
fi

printf 'dnf5-sysimage-umask-gate: %d ok, %d failed\n' "$ok" "$fail"
exit $(( fail == 0 ? 0 : 1 ))
