#!/usr/bin/env bash
# P-I12: scripts/check-packaged-dirs.sh must fail when a payload directory
# (for example niri.service.wants) is missing %dir, and pass on this tree.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CHK="$ROOT/scripts/check-packaged-dirs.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fails=0
ok()  { echo "ok    $*"; pass=$((pass+1)); }
nok() { echo "FAIL  $*"; fails=$((fails+1)); }

if "$CHK" --tree "$ROOT" >"$T/out" 2>&1; then
    ok "r4-tree packaged dirs"
else
    nok "r4-tree packaged dirs"; sed 's/^/      /' "$T/out" | head -20
fi

# Minimal fixture modelled on P-I12: a wants/ directory holding a symlink.
mkfix() {
    local dest="$1" with_dir="$2"
    rm -rf "$dest"
    mkdir -p "$dest/overlay/usr/lib/systemd/user/niri.service.wants"
    mkdir -p "$dest/packaging/rpm"
    ln -s ../avalonos-kanshi.service \
        "$dest/overlay/usr/lib/systemd/user/niri.service.wants/avalonos-kanshi.service"
    # dummy unit so the file path exists
    printf '[Unit]\nDescription=dummy\n' > "$dest/overlay/usr/lib/systemd/user/avalonos-kanshi.service"
    {
        echo '%global name avalonos'
        echo '%files session'
        echo '%license LICENSE'
        echo '%{_userunitdir}/avalonos-kanshi.service'
        if [ "$with_dir" = yes ]; then
            echo '%dir %{_userunitdir}/niri.service.wants'
        fi
        echo '%{_userunitdir}/niri.service.wants/avalonos-kanshi.service'
    } > "$dest/packaging/rpm/avalonos.spec"
}

mkfix "$T/missing" no
if "$CHK" --tree "$T/missing" >"$T/out" 2>&1; then
    nok "missing-%dir should fail"; sed 's/^/      /' "$T/out" | head -8
else
    if grep -q 'niri.service.wants' "$T/out"; then
        ok "missing-%dir fails and names niri.service.wants"
    else
        nok "missing-%dir failed but did not name the directory"
        sed 's/^/      /' "$T/out" | head -8
    fi
fi

mkfix "$T/present" yes
if "$CHK" --tree "$T/present" >"$T/out" 2>&1; then
    ok "present-%dir passes"
else
    nok "present-%dir should pass"; sed 's/^/      /' "$T/out" | head -8
fi

echo "packaged-dirs-test: $pass passed, $fails failed"
[ "$fails" -eq 0 ]
