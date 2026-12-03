#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
unit="$ROOT/overlay/usr/lib/systemd/system/avalonos-flathub-zen.service"
script="$ROOT/overlay/usr/libexec/avalonos/flathub-zen"
spec="$ROOT/packaging/rpm/avalonos.spec"
ok=0; fail=0
check() {
    local desc="$1"; shift
    if "$@"; then echo "ok    $desc"; ok=$((ok + 1));
    else echo "FAIL  $desc"; fail=$((fail + 1)); fi
}
check 'script executable' test -x "$script"
check 'runtime remote addition' grep -q 'remote-add --if-not-exists --system' "$script"
check 'Zen app id' grep -q 'app.zen_browser.zen' "$script"
check 'stamp path' grep -q '/var/lib/avalonos/zen-flatpak.done' "$script"
for line in 'After=network-online.target' 'Wants=network-online.target' 'WantedBy=multi-user.target' 'Type=exec' 'Restart=on-failure' 'RestartSec=120' 'NoNewPrivileges=yes' 'PrivateTmp=yes' 'ProtectHome=yes' 'ProtectKernelTunables=yes' 'ProtectKernelModules=yes' 'ProtectControlGroups=yes' 'ProtectSystem=strict' 'ReadWritePaths=/var/lib/flatpak /var/lib/avalonos /var/tmp /tmp /etc/flatpak'; do
    check "unit $line" grep -Fxq "$line" "$unit"
done
check 'no Before greetd or display-manager' sh -c '! grep -Ei "^Before=.*(greetd|display-manager)" "$1"' sh "$unit"
check 'start limit in Unit only' awk '/^\[/{section=$0} /^StartLimitIntervalSec=/{if (section != "[Unit]" || $0 != "StartLimitIntervalSec=0") bad=1; else found=1} END{exit !(found && !bad)}' "$unit"
check 'remote assertion present' grep -q 'assert_flathub_remote' "$script"
check 'flatpak packaged' grep -qx 'flatpak' "$ROOT/kickstart/packages.inc"
check 'firefox not packaged' sh -c '! grep -qx "firefox" "$1"' sh "$ROOT/kickstart/packages.inc"
for pattern in '^%package firefox([[:space:]]|$)' '^%files firefox([[:space:]]|$)' '^Requires:[[:space:]]*%\{name\}-firefox'; do
    check "spec excludes $pattern" sh -c '! grep -Eq "$1" "$2"' sh "$pattern" "$spec"
done
check 'spec obsoletes avalonos-firefox' grep -Eq '^Obsoletes:[[:space:]]+avalonos-firefox' "$spec"
check 'no Firefox overlay' test ! -e "$ROOT/overlay/etc/firefox"
for file in packaging/overlay.manifest scripts/apply-overlay.sh scripts/check-packaged-dirs.sh; do
    check "$file excludes firefox" sh -c '! grep -qi firefox "$1"' sh "$ROOT/$file"
done
mime="$ROOT/overlay/etc/xdg/mimeapps.list"
for key in x-scheme-handler/http x-scheme-handler/https text/html x-scheme-handler/about x-scheme-handler/unknown; do
    check "$key defaults to Zen" grep -Eq "^${key}=app[.]zen_browser[.]zen[.]desktop;?$" "$mime"
done
check 'Dolphin directory default' grep -Eq '^inode/directory=org[.]kde[.]dolphin[.]desktop;?$' "$mime"
check 'mime excludes Firefox' sh -c '! grep -qi firefox "$1"' sh "$mime"
check 'preset enables Zen' grep -Fxq 'enable avalonos-flathub-zen.service' "$ROOT/packaging/rpm/80-avalonos.preset"
for path in '%{_libexecdir}/avalonos/flathub-zen' '%{_unitdir}/avalonos-flathub-zen.service'; do
    check "firstboot files include $path" awk -v path="$path" '/^%files([[:space:]]|$)/{infiles=($2=="firstboot"); next} /^%(files|package|changelog|description|prep|build|install|check|pre|post|preun|postun|posttrans|pretrans)([[:space:]]|$)/{infiles=0} infiles && index($0,path){found=1} END{exit !found}' "$spec"
done
for macro in post preun postun; do
    check "systemd $macro for Zen" grep -Eq "%systemd_${macro}[[:space:]].*avalonos-flathub-zen[.]service" "$spec"
done
check 'no browser keybind' sh -c '! grep -Ei "spawn[^\n]*(zen|firefox|xdg-open)|hotkey-title[^\n]*browser" "$1"' sh "$ROOT/overlay/etc/niri/config.kdl"
check 'no vendored Zen app paths' sh -c '! find "$1/overlay" -name "*app.zen_browser.zen*" | grep -q .' sh "$ROOT"
check 'no vendored flatpakrepo' sh -c '! find "$1/overlay" -iname "*.flatpakrepo" | grep -q .' sh "$ROOT"
check 'no vendored ostree' sh -c '! find "$1/overlay" \( -iname "*ostree*" -o -path "*/flatpak/repo/*" \) | grep -q .' sh "$ROOT"

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/var/lib/avalonos"
stamp="$T/var/lib/avalonos/zen-flatpak.done"
sed "s#/var/lib/avalonos#$T/var/lib/avalonos#g" "$script" > "$T/script"
chmod +x "$T/script"
cat > "$T/bin/ip" <<'FAKE'
#!/bin/sh
[ "${NO_ROUTE:-0}" = 1 ] || echo 'default via 192.0.2.1'
FAKE
cat > "$T/bin/flatpak" <<'FAKE'
#!/bin/sh
echo "$*" >> "$LOG"
case "$1" in
    info) [ "${INSTALLED:-0}" = 1 ] && exit 0; exit 1 ;;
    remotes) case "$*" in
        *name,url*) printf 'flathub\t%s\n' "${URL:-https://dl.flathub.org/repo/}" ;;
        *name,options*) printf 'flathub\t%s\n' "${OPTIONS:-system}" ;;
    esac ;;
    install) [ "${INSTALL_FAIL:-0}" != 1 ] ;;
esac
FAKE
chmod +x "$T/bin/ip" "$T/bin/flatpak"
export LOG="$T/log"
run_case() {
    local rc=0
    PATH="$T/bin:/usr/bin:/bin" "$1" >/dev/null 2>&1 || rc=$?
    return "$rc"
}
reset_case() { rm -f "$stamp" "$LOG"; : > "$LOG"; }
reset_case; : > "$stamp"
rc=0; run_case "$T/script" || rc=$?
check 'stamped exits 0 without flatpak' sh -c '[ "$1" -eq 0 ] && [ ! -s "$2" ]' sh "$rc" "$LOG"
# Missing flatpak: a PATH that holds only the tools the script needs, so a
# flatpak installed on the host (as in a Fedora gate container) cannot be found.
reset_case; mkdir -p "$T/min"
for t in sh bash grep awk install chmod cat; do ln -sf "$(command -v "$t")" "$T/min/$t"; done
cp "$T/bin/ip" "$T/min/ip"
rc=0; PATH="$T/min" "$T/script" >/dev/null 2>&1 || rc=$?
check 'missing flatpak exits 1' sh -c '[ "$1" -eq 1 ] && [ ! -e "$2" ]' sh "$rc" "$stamp"
reset_case; rc=0; NO_ROUTE=1 run_case "$T/script" || rc=$?
check 'no route exits 1 without flatpak' sh -c '[ "$1" -eq 1 ] && [ ! -s "$2" ] && [ ! -e "$3" ]' sh "$rc" "$LOG" "$stamp"
reset_case; rc=0; URL=https://evil.example/repo/ run_case "$T/script" || rc=$?
check 'hijacked URL fails without install' sh -c '[ "$1" -ne 0 ] && ! grep -q "^install " "$2" && [ ! -e "$3" ]' sh "$rc" "$LOG" "$stamp"
# Remove the actual call, leaving the function intact, to validate the test.
sed '/^assert_flathub_remote$/d' "$T/script" > "$T/no-assert"; chmod +x "$T/no-assert"
reset_case; rc=0; URL=https://evil.example/repo/ run_case "$T/no-assert" || rc=$?
check 'negative control detects missing assertion' sh -c '[ "$1" -eq 0 ] && grep -q "^install " "$2"' sh "$rc" "$LOG"
reset_case; rc=0; OPTIONS=no-gpg-verify,system run_case "$T/script" || rc=$?
check 'disabled GPG fails without install' sh -c '[ "$1" -ne 0 ] && ! grep -q "^install " "$2" && [ ! -e "$3" ]' sh "$rc" "$LOG" "$stamp"
reset_case; rc=0; run_case "$T/script" || rc=$?
check 'happy path installs exactly once and stamps' sh -c '[ "$1" -eq 0 ] && [ -e "$3" ] && [ "$(grep -c "^install " "$2")" -eq 1 ] && grep -Fxq "install -y --system --noninteractive flathub app.zen_browser.zen" "$2"' sh "$rc" "$LOG" "$stamp"
reset_case; rc=0; INSTALL_FAIL=1 run_case "$T/script" || rc=$?
check 'install failure leaves no stamp' sh -c '[ "$1" -ne 0 ] && [ ! -e "$2" ]' sh "$rc" "$stamp"
reset_case; rc=0; INSTALLED=1 run_case "$T/script" || rc=$?
check 'already installed validates remote and stamps without install' sh -c '[ "$1" -eq 0 ] && [ -e "$3" ] && ! grep -q "^install " "$2" && grep -q "^remotes .*name,url" "$2" && grep -q "^remotes .*name,options" "$2"' sh "$rc" "$LOG" "$stamp"
echo "flathub-zen-test: $ok ok, $fail failed"
[ "$fail" -eq 0 ]
