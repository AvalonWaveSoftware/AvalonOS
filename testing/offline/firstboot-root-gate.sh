#!/usr/bin/env bash
# First-boot root state gate (Master Chief 2026-12-03 10:11 PM CT): first
# boot must NEVER leave root with an empty password (`passwd -S root` NP).
# Empty root field -> L/LK. Entered password -> P. Every path is covered:
# empty field, entered password, chpasswd failure mid-way, GRUB failure
# after root, an aborted run (SystemExit/SIGTERM unwinding), a crash before
# the root step, and re-running first boot when root was left NP by
# something else. Writing the FLAG is refused while root is NP.
#
# Runs ONLY in a disposable Fedora 44 container as root: it changes the
# container's own root account (/etc/shadow is restored on exit). It uses
# the real passwd/chpasswd/usermod and imports avalonos-make-user.
# Throwaway passwords are generated in Python with `secrets`, live only in
# memory and are never printed, logged or put on argv.
# Negative control: --negative runs the same checks against a copy of
# make-user whose root guard is removed and whose empty-root path runs
# `passwd -d root`; the gate must FAIL on it.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
mu=$root/overlay/usr/bin/avalonos-make-user
mode=positive
case ${1:-} in --negative) mode=negative ;; '') ;; *) echo "usage: $0 [--negative]" >&2; exit 2 ;; esac
(( EUID == 0 )) || { echo 'Run as root in a disposable Fedora 44 container.' >&2; exit 1; }
[[ -e /run/.containerenv || -e /.dockerenv ]] || { echo 'Refusing: not a container (this gate edits the root account).' >&2; exit 1; }
for t in passwd chpasswd usermod python3; do command -v "$t" >/dev/null || { echo "FAIL: $t missing" >&2; exit 1; }; done
work=$(mktemp -d /tmp/firstboot-root-gate.XXXXXX)
cp -a /etc/shadow "$work/shadow.orig"
trap 'cp -a "$work/shadow.orig" /etc/shadow; rm -rf -- "$work"' EXIT
if [[ $mode == negative ]]; then
    python3 - "$mu" "$work/mu-negative" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
# Remove the guard and make "empty root" mean "no password" (the bug class).
s = s.replace('def ensure_root_not_empty() -> str:', 'def ensure_root_not_empty() -> str:\n    return root_status()\n\ndef _unused_guard() -> str:', 1)
s = s.replace('subprocess.run(["passwd", "-l", "root"], check=True,\n                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n            status = subprocess.run(["passwd", "-S", "--", "root"],',
              'subprocess.run(["passwd", "-d", "root"], check=True,\n                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n            status = subprocess.run(["passwd", "-S", "--", "root"],', 1)
s = s.replace('if len(status) < 2 or status[1] not in ("L", "LK"):', 'if False:', 1)
open(sys.argv[2], "w").write(s)
PY
    mu=$work/mu-negative
fi
export AVALONOS_GRUB_USER_CFG=$work/user.cfg AVALONOS_GRUB_CONFIG=$work/grub.cfg
export AVALONOS_PWQUALITY_CONF=$root/overlay/etc/security/pwquality.conf.d/50-avalonos.conf
set +e
python3 - "$mu" "$work" <<'PY'
import importlib.machinery, importlib.util, os, secrets, string, subprocess, sys
from unittest import mock
mu_path, work = sys.argv[1], sys.argv[2]
loader = importlib.machinery.SourceFileLoader("mu", mu_path)
spec = importlib.util.spec_from_loader("mu", loader); mu = importlib.util.module_from_spec(spec); loader.exec_module(mu)
mu.FLAG = os.path.join(work, "user-ready")
ok = fail = 0
log = []
def status():
    return subprocess.run(["passwd", "-S", "--", "root"], capture_output=True, text=True).stdout.split()[1]
def record(name, want):
    global ok, fail
    st = status()
    good = st in want and st != "NP"
    log.append("%-58s passwd -S root: %-3s %s" % (name, st, "ok" if good else "FAIL (want %s)" % "/".join(want)))
    ok, fail = (ok + 1, fail) if good else (ok, fail + 1)
def pw():
    # Throwaway, policy-shaped, never printed.
    a = string.ascii_letters + string.digits
    return "".join(secrets.choice(a) for _ in range(18)) + "!x9Q"
def make_np():
    subprocess.run(["passwd", "-d", "root"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert status() == "NP"
def make_locked():
    subprocess.run(["usermod", "-p", "!", "root"], check=True)
def guarded(fn):
    try:
        fn()
    except BaseException:
        pass
    finally:
        try:
            mu.ensure_root_not_empty()
        except BaseException:
            pass

# 1 empty root field (root starts locked, the kickstart rootpw --lock state)
make_locked(); guarded(lambda: mu.set_root_password("")); record("1 empty root field", ("L", "LK"))
# 2 empty root field when root started NP
make_np(); guarded(lambda: mu.set_root_password("")); record("2 empty root field, root was NP", ("L", "LK"))
# 3 entered password
make_locked(); p = pw(); guarded(lambda: mu.set_root_password(p)); p = None; record("3 entered root password", ("P", "PS"))
# 4 chpasswd fails mid-way (root started NP)
make_np()
real_run = subprocess.run
def failing_chpasswd(cmd, *a, **k):
    if cmd and cmd[0] == "chpasswd":
        raise subprocess.CalledProcessError(1, cmd)
    return real_run(cmd, *a, **k)
p = pw()
with mock.patch.object(mu.subprocess, "run", failing_chpasswd):
    guarded(lambda: mu.set_root_password(p))
p = None; record("4 chpasswd failure mid-way, root was NP", ("L", "LK"))
# 5 too-short root password rejected (policy), root was NP
make_np(); guarded(lambda: mu.set_root_password("short1!")); record("5 short root password rejected, root was NP", ("L", "LK"))
# 6 abort (SIGTERM unwinding as SystemExit) during the root step, root was NP
make_np()
def abort(*a, **k):
    raise SystemExit(143)
with mock.patch.object(mu, "set_root_password", abort):
    guarded(lambda: mu.set_root_password(""))
record("6 abort (SystemExit 143) during root step, root was NP", ("L", "LK"))
# 7 crash before the root step, then re-run first boot (main guard)
make_np()
with mock.patch.object(mu, "_main", side_effect=RuntimeError("crash")):
    try:
        mu.main()
    except RuntimeError:
        pass
record("7 crash before root step (main finally), root was NP", ("L", "LK"))
make_np()
os.makedirs(os.path.dirname(mu.FLAG), exist_ok=True)
with mock.patch.object(mu, "already_done", return_value=True):
    mu.main()
record("8 re-run first boot (already done), root was NP", ("L", "LK"))
# 9 FLAG refused while root is NP
make_np()
if os.path.exists(mu.FLAG): os.unlink(mu.FLAG)
with mock.patch.object(mu, "daily_ui", return_value=0), mock.patch.object(mu, "ensure_root_not_empty", lambda: status()):
    try:
        mu.run_ui(None); flag_written = os.path.exists(mu.FLAG)
    except mu.RootNotSafe:
        flag_written = os.path.exists(mu.FLAG)
    except AttributeError:
        flag_written = os.path.exists(mu.FLAG)
global_ok = not flag_written
log.append("%-58s FLAG written: %s %s" % ("9 FLAG with root NP", flag_written, "ok" if global_ok else "FAIL"))
ok, fail = (ok + 1, fail) if global_ok else (ok, fail + 1)
mu.ensure_root_not_empty()
# 10 GRUB failure after root password set: root keeps P (RELOCK_ROOT_ON_GRUB_FAILURE=False), never NP
make_locked(); p = pw(); guarded(lambda: mu.set_root_password(p)); p = None
with mock.patch.object(mu, "set_grub_password", side_effect=RuntimeError("grub")):
    guarded(lambda: (mu.set_grub_password("x"), None))
guarded(mu.maybe_relock_root_after_grub_failure)
record("10 GRUB failure after root set (decision: keep P)", ("P", "PS"))
print("\n".join(log))
print("firstboot-root-gate: %d ok, %d failed" % (ok, fail))
sys.exit(1 if fail else 0)
PY
rc=$?
set -e
echo "mode=$mode rc=$rc"
if [[ $mode == negative ]]; then
    (( rc != 0 )) && { echo 'NEGATIVE CONTROL: gate failed as expected'; exit 0; } || { echo 'NEGATIVE CONTROL BROKEN: gate passed on unsafe code'; exit 1; }
fi
exit "$rc"
