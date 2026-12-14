#!/usr/bin/env bash
# Use-after-delete check for rendered kickstarts (QA r6 FAIL 1: the QA test
# block called /root/avalonos-sigcheck.py after %post had deleted it).
#   check-ks-order.sh KS...
# For every `rm PATH...` in a %pre/%post section, no later non-comment line in
# the kickstart may mention PATH unless a line in between re-creates it (PATH
# is then the target of cp/mv/install/mkdir/ln, or of a > / >> redirect).
# Calling a shell function whose body mentions PATH counts as a use of PATH.
# Paths are compared literally (quotes removed), so "$REPO" and /root/x both count.
# A rendered QA kickstart must scope the test-seed dnf to avalonos-local
# (--disablerepo='*' --enablerepo=avalonos-local). A release render must not.
set -euo pipefail
[ $# -ge 1 ] || { echo "usage: $0 KS..." >&2; exit 2; }
exec python3 - "$@" <<'PY'
import re, shlex, sys
rc = 0

def join_commands(content):
    cmds = []
    buf = ""
    cont = False
    for line in content.splitlines():
        stripped = line.strip()
        if not cont and (not stripped or stripped.startswith("#")):
            continue
        piece = stripped[:-1].rstrip() if stripped.endswith("\\") else stripped
        buf = (buf + " " + piece).strip() if buf else piece
        if stripped.endswith("\\"):
            cont = True
            continue
        cmds.append(buf)
        buf = ""
        cont = False
    if buf:
        cmds.append(buf)
    return cmds

def check_testseed_scope(ks, content):
    global rc
    cmds = join_commands(content)
    seed_cmds = [c for c in cmds if "install avalonos-testseed" in c]
    release = "# (release build: no test seed)" in content
    if release and seed_cmds:
        print(f"check-ks-order: {ks}: release kickstart also installs avalonos-testseed", file=sys.stderr)
        rc = 1
        return
    if release:
        if ("avalonos-testseed" in content or "--disablerepo=" in content
                or "--enablerepo=avalonos-local" in content):
            print(f"check-ks-order: {ks}: release kickstart contains test-seed scope", file=sys.stderr)
            rc = 1
        return
    if not seed_cmds:
        if "avalonos-testseed" in content or "--disablerepo=" in content:
            print(f"check-ks-order: {ks}: test-seed dnf is not scoped to avalonos-local", file=sys.stderr)
            rc = 1
        return
    if len(seed_cmds) != 1:
        print(f"check-ks-order: {ks}: expected one test-seed dnf command", file=sys.stderr)
        rc = 1
        return
    cmd = seed_cmds[0]
    required = (
        "--disablerepo='*'",
        "--enablerepo=avalonos-local",
        "--repofrompath=avalonos-local,",
        "--setopt=avalonos-local.gpgcheck=1",
        "--setopt=avalonos-local.repo_gpgcheck=1",
        "--setopt=avalonos-local.gpgkey=file:///etc/pki/rpm-gpg/",
        "--setopt=avalonos-local.skip_if_unavailable=0",
    )
    if any(item not in cmd for item in required):
        print(f"check-ks-order: {ks}: test-seed dnf is not scoped to avalonos-local", file=sys.stderr)
        rc = 1
    # The glob must stay quoted. An unquoted --disablerepo=* is rejected.
    if "--disablerepo=*" in cmd.replace("--disablerepo='*'", ""):
        print(f"check-ks-order: {ks}: test-seed --disablerepo glob is not quoted", file=sys.stderr)
        rc = 1
    for main in cmds:
        if "install avalonos avalonos-scap-l2" in main and ("--disablerepo" in main or "--enablerepo" in main):
            print(f"check-ks-order: {ks}: package install dnf must stay unscoped", file=sys.stderr)
            rc = 1

for ks in sys.argv[1:]:
    lines = open(ks, encoding="utf-8").read().split("\n")
    content = "\n".join(lines)
    check_testseed_scope(ks, content)
    if "AvalonOS installer kickstart" in content:
        required = ["install avalonos avalonos-scap-l2", "preflight=0", "dnf5 -y --setopt=install_weak_deps=False", "grubby --set-default", "# 3.3:", "# CIS Workstation L2.", "rm -f /root/avalonos-sigcheck.py", "%post --log=/root/avalonos-hw-post.log", "dracut -f --regenerate-all", "%post --log=/root/avalonos-final-post.log", "aide --init", "/usr/libexec/avalonos/hardening-verify --write-marker"]
        positions = [content.find(item) for item in required]
        if -1 in positions or positions != sorted(positions):
            print(f"check-ks-order: {ks}: missing or out-of-order installer steps", file=sys.stderr)
            rc = 1
    gone = {}                                   # path -> line number of the rm
    funcs, cur = {}, None                       # shell function -> body text
    for l in lines:
        m = re.match(r"\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{", l)
        if m: cur = m.group(1); funcs[cur] = ""; continue
        if cur is not None:
            if re.match(r"^\}\s*$", l): cur = None
            else: funcs[cur] += l.split("#", 1)[0] + "\n"
    def plain(t): return t.replace('"', "").replace("'", "")
    for n, l in enumerate(lines, 1):
        s = l.strip()
        if not s or s.startswith("#"): continue
        try: words = shlex.split(s, comments=True, posix=True)
        except ValueError: words = s.split()
        called = [f for f in funcs if re.search(r"(^|[;&|({]\s*|\s)" + f + r"(\s|;|$)", s) and not re.match(r"\s*(function\s+)?" + f + r"\s*\(\)", s)]
        for path, at in list(gone.items()):
            via = [f for f in called if path in plain(funcs[f])]
            if via:
                print(f"check-ks-order: {ks}:{n}: {via[0]}() uses {path}, deleted at line {at}: {s[:100]}", file=sys.stderr)
                rc = 1; continue
            if path in plain(s):
                cmd = words[0] if words else ""
                recreate = (cmd in ("cp", "mv", "install", "mkdir", "ln") and words[-1] == path) or \
                           re.search(r">>?\s*['\"]?" + re.escape(path) + r"['\"]?(\s|$)", s)
                if recreate: del gone[path]; continue
                if cmd == "rm": continue
                print(f"check-ks-order: {ks}:{n}: uses {path}, deleted at line {at}: {s[:100]}", file=sys.stderr)
                rc = 1
        if words and words[0] == "rm":
            for w in words[1:]:
                if not w.startswith("-"): gone[w] = n
sys.exit(rc)
PY
