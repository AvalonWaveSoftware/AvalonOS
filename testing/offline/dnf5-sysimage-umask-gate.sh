#!/usr/bin/env bash
# Offline gate for QA-045-M2 / m1l2 (re-scoped from h1-tests to assert (a) + (b)):
#  1. Verifies CIS umask hardening (027/077) is NOT weakened.
#  2. Scope (b): %post software-center does not chmod/chown/find. It calls the
#     fixed helper /usr/libexec/avalonos/sc-autoupdate repair-libdnf5-state,
#     reports a failure on stderr and via logger, and still exits 0 so the RPM
#     transaction succeeds. The helper (sysimage_repair.rs) repairs only the
#     fixed "/" root with O_NOFOLLOW and fchmod/fchown; no env or argv can
#     retarget it. Mode, symlink, and swap behavior is covered by the Rust
#     unit tests in that file. When cargo is on PATH and this tree contains
#     the rust workspace, the gate runs
#     `cargo test -p sc-helper sysimage_repair --offline`. Otherwise it
#     prints SKIP and does not treat the missing toolchain as a pass.
#  3. Scope (a): Verifies sc-helper (core.rs + readonly.rs + lib.rs) keeps
#     helper umask 077 and applies umask 027 ONLY around /usr/bin/dnf5 spawns
#     via safe nix::sys::stat::umask save/restore under a mutex (no unsafe),
#     that every production spawn in those two files goes through that guard,
#     and the runner and repair units use 077 and 027 respectively.
#  4. --negative-control also mutates copies (umask guard removed, extra
#     spawn, unguarded scriptlet command, logger fallback replaced, helper
#     failure handler removed, repair root taken from the environment, and
#     O_NOFOLLOW removed separately from the root open, the directory-component
#     open, and the file open) so a token-only or comment-only pass fails.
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

# 0: tests passed. 1: tests failed. 77: cargo, workspace, or offline registry is absent (SKIP already printed).
run_sysimage_repair_tests() {
    if ! command -v cargo >/dev/null 2>&1; then
        echo "SKIP: sysimage-repair-tests cargo is not available; cargo test -p sc-helper sysimage_repair --offline not run"
        return 77
    fi
    if [[ ! -f $ROOT/rust/Cargo.toml || ! -f $ROOT/scripts/rust-offline-env.sh ]]; then
        echo "SKIP: sysimage-repair-tests cargo workspace is not in this tree; cargo test -p sc-helper sysimage_repair --offline not run"
        return 77
    fi
    if [[ ! -d /usr/share/cargo/registry ]]; then
        echo "SKIP: sysimage-repair-tests offline cargo registry (/usr/share/cargo/registry) is not available; cargo test -p sc-helper sysimage_repair --offline not run"
        return 77
    fi
    local out="$TMP/sysimage-repair-tests.out" rc=0
    (
        export CARGO_HOME="$TMP/cargo-home"
        export CARGO_TARGET_DIR="$TMP/cargo-target"
        # shellcheck disable=SC1090
        . "$ROOT/scripts/rust-offline-env.sh"
        cd "$ROOT/rust"
        if command -v timeout >/dev/null 2>&1; then
            timeout 600 cargo test -p sc-helper sysimage_repair --offline
        else
            cargo test -p sc-helper sysimage_repair --offline
        fi
    ) >"$out" 2>&1 || rc=$?
    if (( rc == 0 )); then
        return 0
    fi
    cat "$out" >&2
    return 1
}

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
    printf 'addFilter(r"avalonos-software-center\\.noarch: W: dangerous-command-in-%%post (chown|chmod)")\n' > "$NC/packaging/rpm/avalonos.rpmlintrc"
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
    if ! (( rc == 1 )) \
        || ! grep -q '^FAIL: spec-post-repair-static ' "$out" \
        || ! grep -q '^FAIL: spec-post-repair-sim ' "$out" \
        || ! grep -q '^FAIL: rpmlintrc-no-post-filter ' "$out" \
        || ! grep -q '^FAIL: sc-helper-core-umask-027 ' "$out" \
        || ! grep -q '^FAIL: sc-helper-readonly-umask-027 ' "$out" \
        || ! grep -q '^FAIL: sc-helper-lib-umask-077 ' "$out" \
        || ! grep -q '^FAIL: autoupdate-service-umask-077 ' "$out"; then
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
    if ! (( rc2 == 1 )) || ! grep -q '^FAIL: spec-post-repair-static ' "$out2"; then
        cat "$out2"
        echo "FAIL: negative control 2 did not reject recursive chown -R (rc=$rc2)" >&2
        exit 1
    fi
    echo "PASS: negative control caught missing remediation, recursive flag, and non-027 helper umasks"

    copy_gate_tree() {
        local dest=$1
        mkdir -p "$dest/overlay/etc/profile.d" \
                 "$dest/overlay/usr/libexec/avalonos" \
                 "$dest/packaging/rpm" \
                 "$dest/rust/sc-helper/src/bin" \
                 "$dest/rust/sc-helper/data/systemd"
        cp -a "$ROOT/overlay/etc/profile.d/avalonos-umask.sh" "$dest/overlay/etc/profile.d/"
        cp -a "$ROOT/overlay/usr/libexec/avalonos/cis-apply" "$dest/overlay/usr/libexec/avalonos/"
        cp -a "$ROOT/overlay/usr/libexec/avalonos/cis-firstscan" "$dest/overlay/usr/libexec/avalonos/"
        cp -a "$ROOT/packaging/rpm/avalonos.spec" "$dest/packaging/rpm/"
        cp -a "$ROOT/packaging/rpm/avalonos.rpmlintrc" "$ROOT/packaging/rpm/79-avalonos-libdnf5.preset" "$dest/packaging/rpm/"
        cp -a "$ROOT/rust/sc-helper/data/systemd/avalonos-autoupdate.service" "$ROOT/rust/sc-helper/data/systemd/avalonos-libdnf5-state-repair."{path,service} "$dest/rust/sc-helper/data/systemd/"
        cp -a "$ROOT/rust/sc-helper/src/autorun.rs" "$dest/rust/sc-helper/src/"
        cp -a "$ROOT/rust/sc-helper/data/systemd/"dnf*-automatic.service.d "$dest/rust/sc-helper/data/systemd/"
        cp -a "$ROOT/rust/sc-helper/src/core.rs" "$dest/rust/sc-helper/src/"
        cp -a "$ROOT/rust/sc-helper/src/readonly.rs" "$dest/rust/sc-helper/src/"
        cp -a "$ROOT/rust/sc-helper/src/lib.rs" "$dest/rust/sc-helper/src/"
        cp -a "$ROOT/rust/sc-helper/src/sysimage_repair.rs" "$dest/rust/sc-helper/src/"
        cp -a "$ROOT/rust/sc-helper/src/bin/sc-autoupdate.rs" "$dest/rust/sc-helper/src/bin/"
    }
    expect_mutation() {
        local name=$1 dest=$2 pattern=$3
        local out="$TMP/${name}.out" rc=0
        bash "$0" --root "$dest" >"$out" 2>&1 || rc=$?
        if (( rc == 1 )) && grep -qE -- "$pattern" "$out"; then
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
    if ! (( base_rc == 0 || base_rc == 77 )) || ! grep -qE '^dnf5-sysimage-umask-gate: [0-9]+ ok, 0 failed$' "$base_out"; then
        cat "$base_out"
        echo "FAIL: unmutated copy did not pass (rc=$base_rc)" >&2
        exit 1
    fi
    echo "PASS: unmutated copy passed"

    UNIT="$TMP/mut-unit"
    copy_gate_tree "$UNIT"
    sed -i.bak 's/ProtectSystem=strict/ProtectSystem=no/' "$UNIT/rust/sc-helper/data/systemd/avalonos-libdnf5-state-repair.service"
    expect_mutation unit-hardening "$UNIT" "^FAIL: libdnf5-repair-units "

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

    DNF022="$TMP/mut-dnf-umask-022"
    copy_gate_tree "$DNF022"
    python3 - "$DNF022/rust/sc-helper/src/core.rs" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = "(prog == DNF5).then_some(Mode::S_IWGRP | Mode::S_IRWXO)"
if old not in text:
    raise SystemExit("027 child umask missing")
path.write_text(text.replace(old, "(prog == DNF5).then_some(Mode::S_IWGRP | Mode::S_IWOTH)", 1), encoding="utf-8")
PY
    expect_mutation dnf-umask-022 "$DNF022" "^FAIL: sc-helper-core-umask-027 "

    for rel in avalonos-autoupdate.service avalonos-libdnf5-state-repair.service; do
        MUT="$TMP/mut-mask-${rel//\//-}"
        copy_gate_tree "$MUT"
        sed -i.bak -E 's/UMask=00(77|27)/UMask=0022/' "$MUT/rust/sc-helper/data/systemd/$rel"
        expect_mutation "mask-${rel//\//-}" "$MUT" '^FAIL: (autoupdate-service-umask-077|libdnf5-repair-units) '
    done
    for rel in dnf-automatic.service.d/50-avalonos.conf dnf5-automatic.service.d/50-avalonos.conf; do
        MUT="$TMP/mut-stock-${rel//\//-}"
        copy_gate_tree "$MUT"
        printf '\nUMask=0022\n' >> "$MUT/rust/sc-helper/data/systemd/$rel"
        expect_mutation "stock-${rel//\//-}" "$MUT" '^FAIL: autoupdate-service-umask-077 '
    done
    ENTRY="$TMP/mut-entry"
    copy_gate_tree "$ENTRY"
    sed -i.bak '/let _ = nix::sys::stat::umask(nix::sys::stat::Mode::S_IRWXG | nix::sys::stat::Mode::S_IRWXO);/d' "$ENTRY/rust/sc-helper/src/autorun.rs"
    expect_mutation missing-entry-umask "$ENTRY" '^FAIL: autoupdate-service-umask-077 '
    WATCH="$TMP/mut-watch"
    copy_gate_tree "$WATCH"
    sed -i.bak '/PathChanged=.*transaction_history.sqlite-wal/d' "$WATCH/rust/sc-helper/data/systemd/avalonos-libdnf5-state-repair.path"
    expect_mutation missing-state-watch "$WATCH" '^FAIL: libdnf5-repair-units '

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
needle = "/usr/libexec/avalonos/sc-autoupdate repair-libdnf5-state"
insert = "touch /usr/lib/sysimage/libdnf5/extra || :\n"
if needle not in text:
    raise SystemExit("helper invocation missing")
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

    HANDLER="$TMP/mut-handler"
    copy_gate_tree "$HANDLER"
    python3 - "$HANDLER/packaging/rpm/avalonos.spec" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = "/usr/libexec/avalonos/sc-autoupdate repair-libdnf5-state || {"
if old not in text:
    raise SystemExit("failure handler missing")
path.write_text(text.replace(old, "/usr/libexec/avalonos/sc-autoupdate repair-libdnf5-state {", 1), encoding="utf-8")
PY
    expect_mutation failure-handler-removed "$HANDLER" "spec-check: helper failure must be caught"

    ENVROOT="$TMP/mut-env-root"
    copy_gate_tree "$ENVROOT"
    python3 - "$ENVROOT/rust/sc-helper/src/sysimage_repair.rs" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = 'repair_at(Path::new("/"))'
if old not in text:
    raise SystemExit("fixed root call missing")
new = 'repair_at(Path::new(std::env::var("LIBDNF5_ROOT").unwrap_or_else(|_| "/".into())))'
path.write_text(text.replace(old, new, 1), encoding="utf-8")
PY
    expect_mutation env-root "$ENVROOT" "spec-check: repair\\(\\) must call repair_at with fixed /"

    drop_nofollow() {
        local dest=$1 kind=$2
        python3 - "$dest/rust/sc-helper/src/sysimage_repair.rs" "$kind" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
kind = sys.argv[2]
text = path.read_text(encoding="utf-8")
needles = {
    "root": ".custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)",
    "directory": "OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC",
    "file": "OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK",
}
old = needles[kind]
if text.count(old) != 1:
    raise SystemExit(f"{kind} open flags missing or not unique")
new = old.replace(" | libc::O_NOFOLLOW", "").replace(" | OFlag::O_NOFOLLOW", "")
path.write_text(text.replace(old, new, 1), encoding="utf-8")
PY
    }

    ROOTOPEN="$TMP/mut-nofollow-root"
    copy_gate_tree "$ROOTOPEN"
    drop_nofollow "$ROOTOPEN" root
    expect_mutation nofollow-root-open "$ROOTOPEN" "spec-check: root open missing O_NOFOLLOW"

    DIROPEN="$TMP/mut-nofollow-dir"
    copy_gate_tree "$DIROPEN"
    drop_nofollow "$DIROPEN" directory
    expect_mutation nofollow-directory-open "$DIROPEN" "spec-check: directory open missing O_NOFOLLOW"

    FILEOPEN="$TMP/mut-nofollow-file"
    copy_gate_tree "$FILEOPEN"
    drop_nofollow "$FILEOPEN" file
    expect_mutation nofollow-file-open "$FILEOPEN" "spec-check: file open missing O_NOFOLLOW"

    STALE_RC="$TMP/mut-stale-rpmlintrc"
    copy_gate_tree "$STALE_RC"
    printf 'addFilter(r"avalonos-software-center\\.noarch: W: dangerous-command-in-%%post (chown|chmod)")\n' >> "$STALE_RC/packaging/rpm/avalonos.rpmlintrc"
    expect_mutation stale-rpmlintrc-filter "$STALE_RC" "^FAIL: rpmlintrc-no-post-filter "

    BROAD_RC="$TMP/mut-broad-rpmlintrc"
    copy_gate_tree "$BROAD_RC"
    printf 'addFilter(r"dangerous-command-in-%%post")\n' >> "$BROAD_RC/packaging/rpm/avalonos.rpmlintrc"
    expect_mutation broad-rpmlintrc-filter "$BROAD_RC" "^FAIL: rpmlintrc-no-post-filter "

    CHMOD_POST="$TMP/mut-chmod-post"
    copy_gate_tree "$CHMOD_POST"
    python3 - "$CHMOD_POST/packaging/rpm/avalonos.spec" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
needle = "/usr/libexec/avalonos/sc-autoupdate repair-libdnf5-state"
insert = "chmod 0755 /usr/lib/sysimage/libdnf5 || :\n"
if needle not in text:
    raise SystemExit("helper invocation missing")
path.write_text(text.replace(needle, insert + needle, 1), encoding="utf-8")
PY
    expect_mutation chmod-in-post "$CHMOD_POST" "spec-check: shell chmod/chown/find is not the descriptor repair"

    sys_rc=0
    run_sysimage_repair_tests || sys_rc=$?
    if (( sys_rc == 0 )); then
        echo "PASS: sysimage-repair-tests cargo test -p sc-helper sysimage_repair --offline"
        exit 0
    elif (( sys_rc == 77 )); then
        exit 77
    else
        echo "FAIL: sysimage-repair-tests cargo test -p sc-helper sysimage_repair --offline failed" >&2
        exit 1
    fi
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

if [[ -f $SPEC ]] && python3 - "$SPEC" "$SCRIPTLET_FILE" \
    "$ROOT/rust/sc-helper/src/sysimage_repair.rs" \
    "$ROOT/rust/sc-helper/src/bin/sc-autoupdate.rs" <<'PY'
import re, sys

spec_path, out_path, repair_rs, bin_rs = sys.argv[1:]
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
    if in_sec and not re.match(r"^%systemd_post\s+avalonos-libdnf5-state-repair\.path\s*$", s):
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
HELPER = "/usr/libexec/avalonos/sc-autoupdate"
VERB = "repair-libdnf5-state"
if not code.strip():
    errs.append("no %post/%posttrans software-center scriptlet found")
if re.search(r"/var/lib/dnf\b", code):
    errs.append("must not touch /var/lib/dnf")
for m in re.finditer(r"/usr/lib/sysimage/\S+", code):
    tok = m.group(0).rstrip("'\";)")
    if tok != "/usr/lib/sysimage/libdnf5":
        errs.append(f"unexpected sysimage target: {tok}")
if re.search(r"\b(?:chmod|chown|find)\b", code):
    errs.append("spec-check: shell chmod/chown/find is not the descriptor repair")
if re.search(r"\b(?:chmod|chown)\b[^\n]*(?:\s-[A-Za-z]*R\b|--recursive\b)", code):
    errs.append("forbidden recursive chmod/chown (-R)")
invocations = [m.group(0).strip() for m in re.finditer(r"/usr/libexec/avalonos/sc-autoupdate\b[^\n|;&]*", code)]
if invocations != [f"{HELPER} {VERB}"]:
    errs.append("spec-check: %post must call the fixed helper /usr/libexec/avalonos/sc-autoupdate repair-libdnf5-state")
if not re.search(rf"{re.escape(HELPER)}\s+{VERB}\s+\|\|\s*\{{", code):
    errs.append("spec-check: helper failure must be caught")
if not re.search(r"\becho\b[^\n]*failed[^\n]*>&2", code):
    errs.append("spec-check: failure must be reported on stderr")
if not re.search(r"\blogger\b[^\n]*libdnf5 state repair failed", code):
    errs.append("spec-check: failure must be logged")
if not re.search(r"\blogger\b[^\n]*\|\|\s*:", code):
    errs.append("repair command missing '|| :'")
stripped_lines = [ln.strip() for ln in code.splitlines() if ln.strip()]
if not stripped_lines or stripped_lines[-1] != ":":
    errs.append("spec-check: scriptlet must end with ':' so the transaction succeeds")

allowed = {"systemctl", HELPER, "echo", "logger", ":"}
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

for name, _pos in commands:
    if name not in allowed:
        errs.append(f"spec-check: unguarded command: {name}")

def production_rust(text):
    # Drop the cfg(test) module and the test-only hook. Security tokens above stay.
    match = re.search(r"(?m)^#\[cfg\(test\)\]", text)
    return text[:match.start()] if match else text

def strip_rust_comments(src):
    # Comments and string bodies are not flag tokens. O_NOFOLLOW in a comment must not count.
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            i += 2
            while i + 1 < n and src[i:i + 2] != "*/":
                i += 1
            i = min(n, i + 2)
            continue
        if c == '"':
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('""')
            continue
        if c == "'":
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if src[i] == "'":
                    i += 1
                    break
                i += 1
            out.append("''")
            continue
        out.append(c)
        i += 1
    return "".join(out)

def balanced_args(text, open_paren):
    depth = 0
    i = open_paren
    while i < len(text):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
        i += 1
    return None

def invocations(text, name):
    found = []
    i = 0
    while True:
        j = text.find(name, i)
        if j < 0:
            break
        before = text[j - 1] if j else ""
        if before.isalnum() or before == "_":
            i = j + 1
            continue
        k = j + len(name)
        while k < len(text) and text[k].isspace():
            k += 1
        if k < len(text) and text[k] == "(":
            args = balanced_args(text, k)
            if args is None:
                return None
            found.append(args)
            i = k + 1
        else:
            i = j + 1
    return found

def has_token(expr, token):
    return re.search(rf"\b{re.escape(token)}\b", expr) is not None

def load_text(path, label):
    try:
        return open(path, encoding="utf-8").read()
    except OSError:
        errs.append(f"spec-check: missing {label}")
        return ""

repair_text = load_text(repair_rs, "sysimage_repair.rs")
bin_text = load_text(bin_rs, "sc-autoupdate.rs")
if repair_text:
    prod = production_rust(repair_text)
    if not re.search(r'repair_at\(\s*Path::new\(\s*"/"\s*\)\s*\)', prod):
        errs.append("spec-check: repair() must call repair_at with fixed /")
    if re.search(r"\bstd::env\b|\benv::var\b|\bstd::env::args\b", prod):
        errs.append("spec-check: repair path must not come from the environment")
    checked = strip_rust_comments(prod)
    root_open = re.search(r"\.open\(\s*root\s*\)", checked)
    root_flags = None
    if root_open:
        prior = checked[:root_open.start()]
        start = prior.rfind(".custom_flags")
        if start >= 0:
            k = start + len(".custom_flags")
            while k < len(checked) and checked[k].isspace():
                k += 1
            if k < len(checked) and checked[k] == "(":
                root_flags = balanced_args(checked, k)
    if root_flags is None or not has_token(root_flags, "O_NOFOLLOW"):
        errs.append("spec-check: root open missing O_NOFOLLOW")
    openats = invocations(checked, "openat")
    if openats is None:
        errs.append("spec-check: directory open missing O_NOFOLLOW")
        errs.append("spec-check: file open missing O_NOFOLLOW")
    else:
        dir_opens = [args for args in openats if has_token(args, "O_DIRECTORY")]
        file_opens = [args for args in openats if not has_token(args, "O_DIRECTORY")]
        if len(dir_opens) != 1 or not has_token(dir_opens[0], "O_NOFOLLOW"):
            errs.append("spec-check: directory open missing O_NOFOLLOW")
        if len(file_opens) != 1 or not has_token(file_opens[0], "O_NOFOLLOW"):
            errs.append("spec-check: file open missing O_NOFOLLOW")
    if "AT_SYMLINK_NOFOLLOW" not in checked:
        errs.append("spec-check: missing AT_SYMLINK_NOFOLLOW")
    if "fchmod" not in checked or "fchown" not in checked:
        errs.append("spec-check: repair must use fchmod/fchown")
    if re.search(r"(?<![A-Za-z0-9_])chmod\(", checked):
        errs.append("spec-check: path chmod is not descriptor repair")
    if re.search(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)", checked):
        errs.append("spec-check: unsafe")
if bin_text:
    if 'args.len() == 2 && args[1] == "repair-libdnf5-state"' not in bin_text:
        errs.append("spec-check: helper verb must be exactly repair-libdnf5-state")
    if "sysimage_repair::repair()" not in bin_text:
        errs.append("spec-check: binary must call repair() on the fixed root")
    if "repair_at(" in bin_text:
        errs.append("spec-check: binary must not pass a repair path")
    if "geteuid().is_root()" not in bin_text:
        errs.append("spec-check: repair entry must require root")

if errs:
    for e in errs:
        print(f"spec-check: {e}" if not e.startswith("spec-check:") else e, file=sys.stderr)
    sys.exit(1)
PY
then
    pass "spec-post-repair-static %post calls the fixed helper, reports failure, and does not fail the transaction"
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
    # Rewrite only the executed copy so the absolute helper can be stubbed.
    # Static checks still see /usr/libexec/avalonos/sc-autoupdate.
    python3 - "$1" "$2" "$3" <<'PY'
import sys
src, dst, stub = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(src, encoding="utf-8").read()
needle = "/usr/libexec/avalonos/sc-autoupdate"
if needle in text:
    text = text.replace(needle, stub)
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
HELPER_LOG="$TMP/helper.log"
: > "$HELPER_LOG"
cat > "$STUB_BIN/sc-autoupdate" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$HELPER_LOG"
exit 0
EOF
chmod 0755 "$STUB_BIN/systemctl" "$STUB_BIN/logger" "$STUB_BIN/chown" "$STUB_BIN/sc-autoupdate"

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

pre_dir_mode=$(mode_of "$STATE_DIR")
pre_file_mode=$(mode_of "$STATE_DIR/packages.toml")
pre_sys_mode=$(mode_of "$STATE_DIR/system.toml")
if [[ -z $pre_dir_mode || -z $pre_file_mode ]]; then
    nok "repro-under-cis-umask stat mode unavailable for $STATE_DIR"
elif [[ $pre_dir_mode == "750" && $pre_file_mode == "640" ]]; then
    pass "repro-under-cis-umask simulated dnf5 write under umask $sim_umask produced $pre_dir_mode/$pre_file_mode"
else
    nok "repro-under-cis-umask unexpected baseline modes $pre_dir_mode/$pre_file_mode under umask $sim_umask"
fi

MAPPED_SCRIPT="$TMP/post-mapped.sh"
if [[ -s $SCRIPTLET_FILE ]]; then
    map_script "$SCRIPTLET_FILE" "$MAPPED_SCRIPT" "$STUB_BIN/sc-autoupdate"
    : > "$HELPER_LOG"
    : > "$CHOWN_LOG"
    sim_rc=0
    PATH="$STUB_BIN:$PATH" bash "$MAPPED_SCRIPT" >/dev/null 2>"$TMP/sim.err" || sim_rc=$?
    sim_rc2=0
    PATH="$STUB_BIN:$PATH" bash "$MAPPED_SCRIPT" >/dev/null 2>>"$TMP/sim.err" || sim_rc2=$?

    post_dir_mode=$(mode_of "$STATE_DIR")
    post_pkg_mode=$(mode_of "$STATE_DIR/packages.toml")
    post_sys_mode=$(mode_of "$STATE_DIR/system.toml")
    nested_mode=$(mode_of "$STATE_DIR/subdir/nested.toml")
    other_mode=$(mode_of "$OTHER_DIR/keep.txt")
    outside_mode=$(mode_of "$OUTSIDE_DIR/secret.txt")
    helper_calls=$(grep -cx 'repair-libdnf5-state' "$HELPER_LOG" || true)

    if [[ -z $post_dir_mode || -z $post_pkg_mode || -z $post_sys_mode || -z $nested_mode || -z $other_mode || -z $outside_mode ]]; then
        nok "spec-post-repair-sim stat mode unavailable"
    elif (( sim_rc == 0 && sim_rc2 == 0 )) \
        && [[ $post_dir_mode == "$pre_dir_mode" && $post_pkg_mode == "$pre_file_mode" && $post_sys_mode == "$pre_sys_mode" ]] \
        && [[ $nested_mode == "600" && $other_mode == "600" && $outside_mode == "600" ]] \
        && [[ $helper_calls == "2" ]] \
        && [[ ! -s $CHOWN_LOG ]]; then
        pass "spec-post-repair-sim %post delegates to the fixed helper and does not itself chmod or chown"
    else
        nok "spec-post-repair-sim unexpected result rc=$sim_rc/$sim_rc2 calls=$helper_calls dir=$post_dir_mode/$pre_dir_mode pkg=$post_pkg_mode/$pre_file_mode sys=$post_sys_mode/$pre_sys_mode nested=$nested_mode other=$other_mode outside=$outside_mode"
    fi

    # Scriptlet delegation: the stub records the helper call. This does not
    # prove the helper refused the symlink; cargo test covers that. The
    # scriptlet itself must not chmod or chown the symlink target.
    SYM_ROOT="$TMP/symroot"
    mkdir -p "$SYM_ROOT/usr/lib/sysimage" "$SYM_ROOT/real"
    chmod 0700 "$SYM_ROOT/real"
    printf 'x\n' > "$SYM_ROOT/real/packages.toml"
    chmod 0600 "$SYM_ROOT/real/packages.toml"
    ln -s "$SYM_ROOT/real" "$SYM_ROOT/usr/lib/sysimage/libdnf5"
    SYM_SCRIPT="$TMP/post-sym.sh"
    map_script "$SCRIPTLET_FILE" "$SYM_SCRIPT" "$STUB_BIN/sc-autoupdate"
    : > "$HELPER_LOG"
    : > "$CHOWN_LOG"
    PATH="$STUB_BIN:$PATH" bash "$SYM_SCRIPT" >/dev/null 2>&1 || true
    sym_dir_mode=$(mode_of "$SYM_ROOT/real")
    sym_file_mode=$(mode_of "$SYM_ROOT/real/packages.toml")
    sym_calls=$(grep -cx 'repair-libdnf5-state' "$HELPER_LOG" || true)
    if [[ -z $sym_dir_mode || -z $sym_file_mode ]]; then
        nok "spec-post-repair-scriptlet-delegation stat mode unavailable"
    elif [[ $sym_dir_mode == "700" && $sym_file_mode == "600" && $sym_calls == "1" && ! -s $CHOWN_LOG ]]; then
        pass "spec-post-repair-scriptlet-delegation %post delegates a symlinked libdnf5 directory to the helper and does not itself chmod or chown"
    else
        nok "spec-post-repair-scriptlet-delegation symlink target changed or the helper was not called (calls=$sym_calls dir=$sym_dir_mode file=$sym_file_mode)"
    fi

    # A failing helper must be reported and must not fail the transaction.
    FAIL_BIN="$TMP/fail-bin"
    FAIL_LOG="$TMP/fail-logger.log"
    mkdir -p "$FAIL_BIN"
    : > "$FAIL_LOG"
    cat > "$FAIL_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    cat > "$FAIL_BIN/logger" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$FAIL_LOG"
exit 0
EOF
    cat > "$FAIL_BIN/sc-autoupdate" <<'EOF'
#!/usr/bin/env bash
echo "libdnf5 state repair failed: injected" >&2
exit 1
EOF
    chmod 0755 "$FAIL_BIN/systemctl" "$FAIL_BIN/logger" "$FAIL_BIN/sc-autoupdate"
    FAIL_SCRIPT="$TMP/post-fail.sh"
    map_script "$SCRIPTLET_FILE" "$FAIL_SCRIPT" "$FAIL_BIN/sc-autoupdate"
    fail_rc=0
    PATH="$FAIL_BIN:$PATH" bash "$FAIL_SCRIPT" >/dev/null 2>"$TMP/fail.err" || fail_rc=$?
    if (( fail_rc == 0 )) \
        && grep -q 'avalonos-software-center: libdnf5 state repair failed' "$TMP/fail.err" \
        && grep -q 'libdnf5 state repair failed' "$FAIL_LOG"; then
        pass "spec-post-repair-helper-failure helper failure is logged and the transaction still exits 0"
    else
        nok "spec-post-repair-helper-failure rc=$fail_rc stderr=$(tr '\n' ' ' < "$TMP/fail.err") logger=$(tr '\n' ' ' < "$FAIL_LOG")"
    fi

else
    nok "spec-post-repair-sim missing extracted scriptlet"
fi

RPMLINTRC="$ROOT/packaging/rpm/avalonos.rpmlintrc"
if [[ ! -f $RPMLINTRC ]]; then
    nok "rpmlintrc-no-post-filter missing $RPMLINTRC"
elif python3 - "$RPMLINTRC" <<'PY'
import ast, pathlib, re, sys

ALLOWED = r"avalonos-firstboot\.noarch: W: dangerous-command-in-%post rm"
SAMPLES = (
    "avalonos-software-center.noarch: W: dangerous-command-in-%post chmod",
    "avalonos-software-center.noarch: W: dangerous-command-in-%post chown",
    "avalonos-software-center.noarch: W: dangerous-command-in-%post find",
    "avalonos-software-center.x86_64: W: dangerous-command-in-%post chmod",
    "avalonos-software-center.x86_64: W: dangerous-command-in-%post chown",
    "avalonos-software-center.x86_64: W: dangerous-command-in-%post find",
)

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
tree = ast.parse(text, filename=sys.argv[1])
bad = []
for node in ast.walk(tree):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "addFilter":
        if not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
            seg = ast.get_source_segment(text, node) or ""
            if "dangerous-command-in-%post" in seg:
                bad.append(f"line {node.lineno}: dynamic addFilter mentions dangerous-command-in-%post")
            continue
        pat = node.args[0].value
        if "dangerous-command-in-%post" in pat and pat != ALLOWED:
            bad.append(f"line {node.lineno}: disallowed dangerous-command-in-%post filter: {pat!r}")
            continue
        try:
            rx = re.compile(pat)
        except re.error as exc:
            bad.append(f"line {node.lineno}: invalid filter regex {pat!r}: {exc}")
            continue
        if any(rx.search(sample) for sample in SAMPLES):
            bad.append(f"line {node.lineno}: filter suppresses software-center %post warning: {pat!r}")
if bad:
    for item in bad:
        print(item, file=sys.stderr)
    sys.exit(1)
PY
then
    pass "rpmlintrc-no-post-filter avalonos.rpmlintrc does not carry disallowed %post filter"
else
    nok "rpmlintrc-no-post-filter avalonos.rpmlintrc carries disallowed dangerous-command-in-%post filter"
fi

# --- 3. Scope (a): Privileged helpers keep umask 077 and apply 027 ONLY to /usr/bin/dnf5 spawns ---
# Validate unit directives and their RPM integration, including exact command and write scope.
if python3 - "$ROOT" <<'PYUNIT'
from pathlib import Path
import re, sys
root = Path(sys.argv[1])
base = root / "rust/sc-helper/data/systemd"
name = "avalonos-libdnf5-state-repair"
try:
    def read_unit(suffix):
        entries = {}
        section = None
        for raw in (base / (name + suffix)).read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
            elif "=" in line:
                key, value = line.split("=", 1)
                entries.setdefault((section, key), []).append(value)
            else:
                raise ValueError("invalid unit line")
        return entries
    svc, path = read_unit(".service"), read_unit(".path")
    required = {"Type": "oneshot", "ExecStart": "/usr/libexec/avalonos/sc-autoupdate repair-libdnf5-state", "NoNewPrivileges": "yes", "PrivateTmp": "yes", "PrivateNetwork": "yes", "ProtectHome": "yes", "ProtectSystem": "strict", "ReadWritePaths": "/usr/lib/sysimage/libdnf5", "CapabilityBoundingSet": "CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE", "RestrictAddressFamilies": "AF_UNIX", "LockPersonality": "yes", "MemoryDenyWriteExecute": "yes", "SystemCallArchitectures": "native", "UMask": "0027"}
    for key, value in required.items():
        assert svc.get(("Service", key)) == [value], key
    assert not any(k.startswith("Exec") and k != "ExecStart" for section, k in svc if section == "Service")
    watches = path.get(("Path", "PathChanged"), [])
    for file in ("packages.toml", "nevras.toml", "groups.toml", "environments.toml", "modules.toml", "system.toml", "transaction_history.sqlite", "transaction_history.sqlite-wal", "transaction_history.sqlite-shm"):
        assert "/usr/lib/sysimage/libdnf5/" + file in watches, file
    assert path.get(("Path", "Unit")) == [name + ".service"]
    assert path.get(("Install", "WantedBy")) == ["paths.target"]
    for unit in (svc, path):
        assert unit.get(("Unit", "StartLimitIntervalSec")) == ["60"]
        assert unit.get(("Unit", "StartLimitBurst")) == ["10"]
    assert (root / "packaging/rpm/79-avalonos-libdnf5.preset").read_text().strip() == "enable " + name + ".path"
    spec = (root / "packaging/rpm/avalonos.spec").read_text()
    for suffix in ("path", "service"):
        assert f"install -Dpm 0644 rust/sc-helper/data/systemd/{name}.{suffix} %{{buildroot}}%{{_unitdir}}/{name}.{suffix}" in spec
        assert f"%attr(0644,root,root) %{{_unitdir}}/{name}.{suffix}" in spec
    assert "%attr(0644,root,root) %{_presetdir}/79-avalonos-libdnf5.preset" in spec
    assert "install -Dpm 0644 packaging/rpm/79-avalonos-libdnf5.preset %{buildroot}%{_presetdir}/79-avalonos-libdnf5.preset" in spec
    post = re.search(r"(?ms)^%post software-center\n(.*?)(?=^%(?:preun|postun|post|files)\b)", spec).group(1)
    sequence = ["repair-libdnf5-state", "%systemd_post " + name + ".path", "systemctl daemon-reload || :", "systemctl preset " + name + ".path || :", "systemctl start " + name + ".path || :"]
    offsets = [post.index(x) for x in sequence]
    assert offsets == sorted(offsets)
    for action in ("preun", "postun"):
        assert f"%{action} software-center\n%systemd_{action} {name}.path" in spec
except (OSError, AssertionError, ValueError, AttributeError) as exc:
    print(f"unit check: {exc}", file=sys.stderr)
    sys.exit(1)
PYUNIT
then
    pass "libdnf5-repair-units watch, hardening and RPM integration"
else
    nok "libdnf5-repair-units missing or incorrect watch, hardening or RPM integration"
fi

if python3 - "$ROOT" <<'PYAUTO'
from pathlib import Path
import re, sys
root = Path(sys.argv[1])
base = root / "rust/sc-helper/data/systemd"
try:
    for rel in ("avalonos-autoupdate.service", "dnf-automatic.service.d/50-avalonos.conf", "dnf5-automatic.service.d/50-avalonos.conf"):
        text = (base / rel).read_text()
        masks = re.findall(r"(?m)^\s*UMask\s*=\s*(\S+)\s*$", text)
        assert masks == (["0077"] if rel == "avalonos-autoupdate.service" else []), rel
    src = (root / "rust/sc-helper/src/autorun.rs").read_text()
    entry = src.split("pub fn entry() -> i32 {", 1)[1].split("\n}", 1)[0]
    assert re.match(r"\s*(?://[^\n]*\n\s*)*let _ = nix::sys::stat::umask\(nix::sys::stat::Mode::S_IRWXG \| nix::sys::stat::Mode::S_IRWXO\);", entry)
except (OSError, AssertionError, IndexError) as exc:
    print(f"runner umask check: {exc}", file=sys.stderr)
    sys.exit(1)
PYAUTO
then
    pass "autoupdate-service-umask-077 runner unit and entry establish 077; stock drop-ins do not override it"
else
    nok "autoupdate-service-umask-077 runner entry or unit mask missing or incorrect"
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
if child:
    cbody = child.group(0)
    has_027 = re.search(r"S_IWGRP\s*\|\s*(?:Mode::)?S_IRWXO|0o0*27", cbody)
    has_022 = re.search(r"S_IWOTH|0o0*22", cbody)
    if not has_027 or has_022:
        errs.append("missing 027")
else:
    errs.append("missing 027")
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
    pass "sc-helper-core-umask-027 rust/sc-helper/src/core.rs keeps 077 and sets 027 only for DNF5 under Mutex (no unsafe)"
else
    nok "sc-helper-core-umask-027 rust/sc-helper/src/core.rs missing scoped mutex-guarded 027 for DNF5 / 077 helper umask"
fi

SC_READONLY="$ROOT/rust/sc-helper/src/readonly.rs"
if [[ -f $SC_READONLY ]] && check_spawn_guard "$SC_READONLY" paths::DNF; then
    pass "sc-helper-readonly-umask-027 rust/sc-helper/src/readonly.rs sets 027 only for paths::DNF under Mutex (no unsafe)"
else
    nok "sc-helper-readonly-umask-027 rust/sc-helper/src/readonly.rs missing scoped mutex-guarded 027 for paths::DNF"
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

sys_rc=0
run_sysimage_repair_tests || sys_rc=$?
if (( sys_rc == 0 )); then
    pass "sysimage-repair-tests cargo test -p sc-helper sysimage_repair --offline"
elif (( sys_rc != 77 )); then
    nok "sysimage-repair-tests cargo test -p sc-helper sysimage_repair --offline failed"
fi

printf 'dnf5-sysimage-umask-gate: %d ok, %d failed\n' "$ok" "$fail"
if (( fail != 0 )); then
    exit 1
fi
if (( sys_rc == 77 )); then
    exit 77
fi
exit 0
