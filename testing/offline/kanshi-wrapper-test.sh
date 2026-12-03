#!/bin/bash
# avalonos-kanshi wrapper and unit: starter copy, permissions, exec, wait, wiring.
# Run: testing/offline/kanshi-wrapper-test.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WRAP="$ROOT/overlay/usr/libexec/avalonos/kanshi"
UNIT="$ROOT/overlay/usr/lib/systemd/user/avalonos-kanshi.service"
WANTS="$ROOT/overlay/usr/lib/systemd/user/niri.service.wants/avalonos-kanshi.service"
STARTER="$ROOT/overlay/usr/share/AvalonOS/kanshi/config"
T="$(mktemp -d)"
fail=0
cleanup() { rm -rf "$T"; }
trap cleanup EXIT

ok() { printf 'ok  %s\n' "$1"; }
bad() { printf 'FAIL  %s: %s\n' "$1" "$2"; fail=1; }
file_mode() { python3 -c 'import os,stat,sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode))[2:])' "$1"; }

mkdir -p "$T/bin" "$T/rt" "$T/cfg" "$T/out"
# Fake kanshi: record argv and env, then exit 0 (do not hang).
cat > "$T/bin/kanshi" <<'X'
#!/bin/sh
printf '%s\n' "$*" > "$OUT/argv"
printf '%s\n' "${WAYLAND_DISPLAY-}" > "$OUT/wd"
printf '%s\n' "$PWD" > "$OUT/pwd"
exit 0
X
chmod +x "$T/bin/kanshi"

run_wrap() {
    # $1 test tag; remaining env already exported by caller via env prefix
    local tag="$1"
    shift
    rm -f "$T/out/argv" "$T/out/wd"
    set +e
    "$@" >"$T/out/stdout" 2>"$T/out/stderr"
    rc=$?
    set -e
    echo "$rc" > "$T/out/rc"
}

# 1. Missing user config: copy starter, 0600, exec kanshi -c that file
export OUT="$T/out" HOME="$T/home" XDG_CONFIG_HOME="$T/cfghome" XDG_RUNTIME_DIR="$T/rt"
export WAYLAND_DISPLAY=wayland-1
export AVALONOS_TEST=1
export AVALONOS_KANSHI="$T/bin/kanshi"
export AVALONOS_KANSHI_STARTER="$STARTER"
unset AVALONOS_KANSHI_CONFIG
rm -rf "$T/cfghome"
run_wrap copy-starter env HOME="$HOME" XDG_CONFIG_HOME="$XDG_CONFIG_HOME" \
    XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" WAYLAND_DISPLAY="$WAYLAND_DISPLAY" \
    OUT="$OUT" AVALONOS_KANSHI="$AVALONOS_KANSHI" \
    AVALONOS_KANSHI_STARTER="$STARTER" "$WRAP"
cfg="$T/cfghome/kanshi/config"
if [ "$(cat "$T/out/rc")" = 0 ] && [ -f "$cfg" ] && [ "$(file_mode "$cfg")" = 600 ] \
    && grep -q 'comment-only' "$cfg" && grep -q -- "-c $cfg" "$T/out/argv" \
    && [ "$(cat "$T/out/wd")" = wayland-1 ]; then
    ok "copy-starter-0600-exec"
else
    bad "copy-starter-0600-exec" "rc=$(cat "$T/out/rc") cfg=$(ls -l "$cfg" 2>&1) argv=$(cat "$T/out/argv" 2>&1) err=$(cat "$T/out/stderr")"
fi

# 1b. P-I3-011: refuse a dest symlink (including dangling) and a starter symlink.
rm -rf "$T/symhome" "$T/sym-target" "$T/starterlink"
mkdir -p "$T/symhome/kanshi"
ln -s "$T/sym-target" "$T/symhome/kanshi/config"
run_wrap dest-symlink env AVALONOS_TEST=1 AVALONOS_KANSHI_CONFIG="$T/symhome/kanshi/config" \
    AVALONOS_KANSHI_STARTER="$STARTER" XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" \
    WAYLAND_DISPLAY=wayland-1 OUT="$OUT" AVALONOS_KANSHI="$AVALONOS_KANSHI" "$WRAP"
if [ "$(cat "$T/out/rc")" != 0 ] && [ -L "$T/symhome/kanshi/config" ] \
    && [ ! -e "$T/sym-target" ] && grep -q 'symlink' "$T/out/stderr"; then
    ok "starter-refuses-dest-symlink"
else
    bad "starter-refuses-dest-symlink" "rc=$(cat "$T/out/rc") err=$(cat "$T/out/stderr") ls=$(ls -l "$T/symhome/kanshi" "$T/sym-target" 2>&1)"
fi
ln -s "$STARTER" "$T/starterlink"
run_wrap starter-symlink env AVALONOS_TEST=1 AVALONOS_KANSHI_CONFIG="$T/symhome2/kanshi/config" \
    AVALONOS_KANSHI_STARTER="$T/starterlink" XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" \
    WAYLAND_DISPLAY=wayland-1 OUT="$OUT" AVALONOS_KANSHI="$AVALONOS_KANSHI" "$WRAP"
if [ "$(cat "$T/out/rc")" != 0 ] && [ ! -e "$T/symhome2/kanshi/config" ] \
    && grep -q 'symlink' "$T/out/stderr"; then
    ok "starter-refuses-source-symlink"
else
    bad "starter-refuses-source-symlink" "rc=$(cat "$T/out/rc") err=$(cat "$T/out/stderr")"
fi

# 1c. P-I1-011: without AVALONOS_TEST the hook binary must not be executed.
run_wrap hooks-gated timeout 2 env -u AVALONOS_TEST AVALONOS_KANSHI="$T/bin/kanshi" \
    AVALONOS_KANSHI_CONFIG="$T/emptyhome-gated/kanshi/config" \
    AVALONOS_KANSHI_STARTER="$STARTER" XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" \
    WAYLAND_DISPLAY=wayland-1 OUT="$OUT" "$WRAP"
if [ -e "$T/out/argv" ]; then
    bad "hooks-gated-without-test" "AVALONOS_KANSHI ran without AVALONOS_TEST=1"
else
    ok "hooks-gated-without-test"
fi

# 2. Existing user config is not overwritten
echo "profile keep-me { output eDP-1 enable }" > "$cfg"
chmod 600 "$cfg"
run_wrap keep-existing env HOME="$HOME" XDG_CONFIG_HOME="$XDG_CONFIG_HOME" \
    XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" WAYLAND_DISPLAY="$WAYLAND_DISPLAY" \
    OUT="$OUT" AVALONOS_KANSHI="$AVALONOS_KANSHI" \
    AVALONOS_KANSHI_STARTER="$STARTER" "$WRAP"
if [ "$(cat "$T/out/rc")" = 0 ] && grep -q 'keep-me' "$cfg"; then
    ok "existing-config-kept"
else
    bad "existing-config-kept" "rc=$(cat "$T/out/rc") body=$(cat "$cfg")"
fi

# 3. Missing starter: still create 0600 empty file
rm -rf "$T/emptyhome"
export AVALONOS_KANSHI_CONFIG="$T/emptyhome/kanshi/config"
export AVALONOS_KANSHI_STARTER="$T/missing-starter"
run_wrap no-starter env AVALONOS_KANSHI_CONFIG="$AVALONOS_KANSHI_CONFIG" \
    AVALONOS_KANSHI_STARTER="$AVALONOS_KANSHI_STARTER" \
    XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" WAYLAND_DISPLAY="$WAYLAND_DISPLAY" \
    OUT="$OUT" AVALONOS_KANSHI="$AVALONOS_KANSHI" "$WRAP"
ecfg="$T/emptyhome/kanshi/config"
if [ "$(cat "$T/out/rc")" = 0 ] && [ -f "$ecfg" ] && [ ! -s "$ecfg" ] \
    && [ "$(file_mode "$ecfg")" = 600 ]; then
    ok "missing-starter-empty-0600"
else
    bad "missing-starter-empty-0600" "rc=$(cat "$T/out/rc") $(ls -l "$ecfg" 2>&1) err=$(cat "$T/out/stderr")"
fi
unset AVALONOS_KANSHI_CONFIG

run_wrap no-home env -u HOME -u XDG_CONFIG_HOME -u AVALONOS_KANSHI_CONFIG \
    WAYLAND_DISPLAY=wayland-1 OUT="$OUT" AVALONOS_KANSHI="$AVALONOS_KANSHI" "$WRAP"
if [ "$(cat "$T/out/rc")" != 0 ] && [ ! -e "$T/out/argv" ] && grep -q 'HOME' "$T/out/stderr"; then
    ok "missing-home-fails"
else
    bad "missing-home-fails" "rc=$(cat "$T/out/rc") err=$(cat "$T/out/stderr")"
fi

# 4. No WAYLAND_DISPLAY and no socket: fail quickly
unset WAYLAND_DISPLAY
run_wrap no-wayland env AVALONOS_KANSHI_CONFIG="$T/emptyhome/kanshi/config" \
    AVALONOS_KANSHI_STARTER="$STARTER" XDG_RUNTIME_DIR="$T/rt-empty" \
    AVALONOS_KANSHI_WAIT_MAX=1 OUT="$OUT" AVALONOS_KANSHI="$AVALONOS_KANSHI" \
    "$WRAP"
if [ "$(cat "$T/out/rc")" != 0 ] && grep -q 'WAYLAND_DISPLAY' "$T/out/stderr"; then
    ok "no-wayland-fails"
else
    bad "no-wayland-fails" "rc=$(cat "$T/out/rc") err=$(cat "$T/out/stderr")"
fi

# 5. Discover a Wayland socket in XDG_RUNTIME_DIR
mkdir -p "$T/rt2"
rm -f "$T/rt2/wayland-99"
if python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(sys.argv[1]); s.close()' "$T/rt2/wayland-99" 2>"$T/out/socket-error"; then
run_wrap socket-discover env AVALONOS_KANSHI_CONFIG="$T/emptyhome/kanshi/config" \
    AVALONOS_KANSHI_STARTER="$STARTER" XDG_RUNTIME_DIR="$T/rt2" \
    AVALONOS_KANSHI_WAIT_MAX=2 OUT="$OUT" AVALONOS_KANSHI="$AVALONOS_KANSHI" \
    "$WRAP"
if [ "$(cat "$T/out/rc")" = 0 ] && [ "$(cat "$T/out/wd")" = wayland-99 ]; then
    ok "wayland-socket-discover"
else
    bad "wayland-socket-discover" "rc=$(cat "$T/out/rc") wd=$(cat "$T/out/wd" 2>&1) err=$(cat "$T/out/stderr")"
fi
python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(sys.argv[1]); s.close()' "$T/rt2/wayland-100"
run_wrap ambiguous env -u WAYLAND_DISPLAY AVALONOS_TEST=1 AVALONOS_KANSHI_CONFIG="$T/emptyhome/kanshi/config"     XDG_RUNTIME_DIR="$T/rt2" AVALONOS_KANSHI_WAIT_MAX=1 OUT="$OUT"     AVALONOS_KANSHI="$AVALONOS_KANSHI" "$WRAP"
if [ "$(cat "$T/out/rc")" != 0 ] && [ ! -e "$T/out/argv" ]; then
    ok "ambiguous-wayland-fails"
else
    bad "ambiguous-wayland-fails" "rc=$(cat "$T/out/rc")"
fi
run_wrap explicit env AVALONOS_TEST=1 WAYLAND_DISPLAY=wayland-chosen AVALONOS_KANSHI_CONFIG="$T/emptyhome/kanshi/config"     XDG_RUNTIME_DIR="$T/rt2" OUT="$OUT" AVALONOS_KANSHI="$AVALONOS_KANSHI" "$WRAP"
if [ "$(cat "$T/out/rc")" = 0 ] && [ "$(cat "$T/out/wd")" = wayland-chosen ]; then
    ok "explicit-wayland-preferred"
else
    bad "explicit-wayland-preferred" "rc=$(cat "$T/out/rc")"
fi
rm -f "$T/rt2/wayland-100"
rm -f "$T/rt2/wayland-99"
else
    if grep -q 'PermissionError: \[Errno 1\]' "$T/out/socket-error"; then
        printf 'SKIP  wayland-socket-discover: sandbox denied Unix socket creation\n'
    else
        bad "wayland-socket-discover" "$(cat "$T/out/socket-error")"
    fi
fi

# 6. Unit wiring
needles=(
    "ExecStart=/usr/libexec/avalonos/kanshi"
    "After=niri.service"
    "PartOf=niri.service"
    "WantedBy=niri.service"
    "Restart=on-failure"
    "NoNewPrivileges=yes"
    "PrivateTmp=yes"
    "StartLimitBurst=3"
    "StartLimitIntervalSec=30"
    "ProtectHome=read-only"
    "ReadWritePaths=%t"
    "ReadWritePaths=-%h/.config/kanshi"
)
for n in "${needles[@]}"; do
    if grep -qF "$n" "$UNIT"; then
        ok "unit:$n"
    else
        bad "unit:$n" "not in unit"
    fi
done
if grep -E -q '^ProtectHome=yes' "$UNIT"; then
    bad "unit-config-access" "ProtectHome=yes blocks user config"
else
    ok "unit-config-access"
fi
if grep -E -q '^ConditionEnvironment=' "$UNIT"; then
    bad "unit-no-condition-wayland" "ConditionEnvironment would fail-closed before niri imports the socket"
else
    ok "unit-no-condition-wayland"
fi
if [ -L "$WANTS" ]; then
    target=$(readlink "$WANTS")
    case "$target" in
        *avalonos-kanshi.service) ok "wants-symlink" ;;
        *) bad "wants-symlink" "target=$target" ;;
    esac
else
    bad "wants-symlink" "missing $WANTS"
fi
# Do not enable Fedora's unit
if grep -R -l 'kanshi.service' "$ROOT/overlay/usr/lib/systemd" | grep -v avalonos-kanshi | grep -q .; then
    bad "no-fedora-kanshi-enable" "unexpected unit reference"
else
    ok "no-fedora-kanshi-enable"
fi
if grep -R "WantedBy=.*kanshi.service" "$ROOT/overlay" | grep -v avalonos-kanshi | grep -q .; then
    bad "no-wantedby-fedora-kanshi" "found a WantedBy of Fedora kanshi"
else
    ok "no-wantedby-fedora-kanshi"
fi

# 7. Packaging: kanshi in packages.inc and spec; nwg-displays not added
if grep -qx 'kanshi' "$ROOT/kickstart/packages.inc"; then
    ok "packages.inc-kanshi"
else
    bad "packages.inc-kanshi" "kanshi not a packages.inc line"
fi
if grep -qx 'nwg-displays' "$ROOT/kickstart/packages.inc"     || grep -E -q '^\s*Requires:.*nwg-displays' "$ROOT/packaging/rpm/avalonos.spec"; then
    bad "no-nwg-displays" "nwg-displays must not be packaged"
else
    ok "no-nwg-displays"
fi
if grep -q '^Version:[[:space:]]*0.3.0' "$ROOT/packaging/rpm/avalonos.spec" \
    && grep -q 'Requires:[[:space:]]*kanshi' "$ROOT/packaging/rpm/avalonos.spec"; then
    ok "spec-version-kanshi"
else
    bad "spec-version-kanshi" "Version/Requires missing"
fi
# nvim-lsp stays 0.1.0-2; nvim-parsers is 0.1.0-4.
if grep -q '^Version:[[:space:]]*0.1.0' "$ROOT/packaging/rpm/avalonos-nvim-lsp.spec" \
    && grep -q '^Release:[[:space:]]*2' "$ROOT/packaging/rpm/avalonos-nvim-lsp.spec" \
    && grep -q '^Version:[[:space:]]*0.1.0' "$ROOT/packaging/rpm/avalonos-nvim-parsers.spec" \
    && grep -q '^Release:[[:space:]]*4' "$ROOT/packaging/rpm/avalonos-nvim-parsers.spec"; then
    ok "nvim-lsp-0.1.0-2-parsers-0.1.0-4"
else
    bad "nvim-lsp-0.1.0-2-parsers-0.1.0-4" "nvim-lsp or nvim-parsers version/release is wrong"
fi

# 8. Default niri config has no output { } blocks
if grep -E '^[[:space:]]*output[[:space:]]' "$ROOT/overlay/etc/niri/config.kdl"; then
    bad "niri-no-output-blocks" "found an output block"
else
    ok "niri-no-output-blocks"
fi
# Starter has no live output directives (commented examples only)
if grep -E '^[[:space:]]*output[[:space:]]' "$STARTER"; then
    bad "starter-comment-only" "starter has an active output line"
else
    ok "starter-comment-only"
fi

# 9. shellcheck
if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck -s sh "$WRAP"; then
        ok "shellcheck-wrapper"
    else
        bad "shellcheck-wrapper" "shellcheck failed"
    fi
else
    bad "shellcheck-wrapper" "shellcheck not installed"
fi

if [ "$fail" -ne 0 ]; then
    echo "kanshi-wrapper-test: FAILED"
    exit 1
fi
echo "kanshi-wrapper-test: ok"
