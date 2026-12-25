#!/usr/bin/env bash
# Offline assertions for both rendered installer paths, including QA ordering.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
# The scan enforces local key URLs; this policy is implemented by the scanner,
# not duplicated in the kickstart.
grep -Fq 'strip_prefix("file:///etc/pki/rpm-gpg/")' "$root/rust/dnf-config-scan/src/lib.rs" || fail 'scanner local-key policy'
for build in 0 1; do
    for mode in picker erase; do
        ks="$tmp/$build-$mode.ks"
        if [ "$mode" = picker ]; then
            AVALONOS_TEST_BUILD="$build" "$root/scripts/render-kickstart.sh" "$ks"
        else
            AVALONOS_TEST_BUILD="$build" "$root/scripts/render-kickstart.sh" --erase-all "$ks"
        fi
        "$root/scripts/check-ks-order.sh" "$ks"
        # TEST renders scope the seed dnf to the ISO repo. Release renders do not.
        if [ "$build" = 1 ]; then
            grep -Fq -- "--disablerepo='*'" "$ks" || fail "TEST render missing --disablerepo='*'"
            grep -Fq -- '--enablerepo=avalonos-local' "$ks" || fail 'TEST render missing --enablerepo=avalonos-local'
            grep -Fq -- '--setopt=avalonos-local.gpgcheck=1' "$ks" || fail 'TEST render missing local gpgcheck'
            grep -Fq -- '--setopt=avalonos-local.repo_gpgcheck=1' "$ks" || fail 'TEST render missing local repo_gpgcheck'
            grep -Fq -- '--setopt=avalonos-local.skip_if_unavailable=0' "$ks" || fail 'TEST render missing skip_if_unavailable=0'
            grep -Fq -- 'install avalonos-testseed' "$ks" || fail 'TEST render missing testseed install'
        else
            if grep -Fq -- '--disablerepo=' "$ks"; then fail 'release render contains --disablerepo'; fi
            if grep -Fq -- '--enablerepo=avalonos-local' "$ks"; then fail 'release render enables avalonos-local'; fi
            if grep -Fq 'avalonos-testseed' "$ks"; then fail 'release render contains avalonos-testseed'; fi
            grep -Fq -- '# (release build: no test seed)' "$ks" || fail 'release render missing empty test-seed marker'
        fi
        grep -Fqx '%packages --exclude-weakdeps --excludedocs --ignoremissing' "$ks" || fail 'package options'
        for pin in fwupd-efi fwupd-plugin-uefi-capsule-data libdnf5-plugin-systemd-inhibit libdnf5-plugin-expired-pgp-keys dosfstools libdnf5-plugin-actions; do
            grep -Fxq -- "$pin" "$ks" || fail "missing package $pin"
        done
        # Capture the three chroot posts separately; do not count the nochroot post.
        awk '
          /^%post --log=\/root\/avalonos-post.log / {p=1; next}
          /^%post --log=\/root\/avalonos-hw-post.log / {p=2; next}
          /^%post --log=\/root\/avalonos-final-post.log / {p=3; next}
          /^%end$/ {p=0} p {print > (dir "/post" p)}
        ' dir="$tmp" "$ks"
        main="$tmp/post1"; hw="$tmp/post2"; final="$tmp/post3"
        for pattern in 'gpg --batch --show-keys --with-colons' 'primary_count' '"${PIN[$f]}"' '/usr/libexec/avalonos/dnf-config-scan' 'rpm --verifydb' 'for delay in 10 30 90' 'sleep "$delay"' 'dnf5 -y --setopt=install_weak_deps=False --setopt=skip_if_unavailable=0 --setopt=sslverify=1 --setopt=gpgcheck=1 upgrade' 'dnf5 check' 'if [ "$preflight" -eq 0 ]; then' 'if [ "$upgrade_rc" -ne 0 ]; then' '/var/lib/avalonos/upgrade-deferred' 'grubby --set-default' '/usr/libexec/avalonos/cis-apply'; do
            grep -Fq "$pattern" "$main" || fail "missing $pattern"
        done
        [ "$(grep -Fxc 'scan_ok' "$main")" -eq 1 ] || fail 'post-upgrade scan must be unconditional'
        [ "$(grep -Fxc 'audit_signatures' "$main")" -ge 2 ] || fail 'signature audits'
        # Exercise the function extracted from the rendered kickstart with a stub.
        awk '/^scan_ok\(\) \{$/ {p=1} p {print} p && /^\}$/ {exit}' "$main" > "$tmp/scan-function"
        [ -s "$tmp/scan-function" ] || fail 'scan helper missing'
        sed "s|/usr/libexec/avalonos/dnf-config-scan|$tmp/scanner|g" "$tmp/scan-function" > "$tmp/scan-test-function"
        for code in 0 1 2 127; do
            printf '#!/usr/bin/env bash\nexit %s\n' "$code" > "$tmp/scanner"
            chmod 700 "$tmp/scanner"
            if bash -c 'source "$1"; scan_ok' _ "$tmp/scan-test-function"; then
                [ "$code" -le 1 ] || fail "scan helper accepted $code"
            else
                [ "$code" -gt 1 ] || fail "scan helper rejected $code"
            fi
            if [ "$code" -eq 1 ] || [ "$code" -eq 2 ]; then
                result="$(bash -c 'set -e; source "$1"; scan_ok; echo continued' _ "$tmp/scan-test-function")" || result=failed
                if [ "$code" -eq 1 ]; then
                    [ "$result" = continued ] || fail 'WARN aborted set -e'
                else
                    [ "$result" = failed ] || fail 'FAIL continued under set -e'
                fi
            fi
        done
        ! grep -Eq '^[[:space:]]*aide --init' "$main" "$hw" || fail 'early AIDE'
        ! grep -Fq '/usr/libexec/avalonos/install-user-finalize' "$main" "$hw" || fail 'install-user-finalize must not run before testseed/hw-setup dnf calls'
        grep -Fxq 'dracut -f --regenerate-all' "$hw" || fail 'dracut'
        grep -Fxq '/usr/libexec/avalonos/install-user-finalize' "$final" || fail 'final install-user-finalize'
        grep -Fxq 'aide --init' "$final" || fail 'final AIDE'
        grep -Fxq '/usr/libexec/avalonos/hardening-verify --write-marker' "$final" || fail 'hardening marker'
        awk '
          /# 3\.1:/ {pre=NR} /gpg --batch --show-keys/ {key=NR}
          /^scan_ok \|\| preflight=1$/ {scan=NR} /rpm --verifydb \|\| preflight=1/ {db=NR}
          /dnf5 -y .* upgrade/ {upgrade=NR} /^        rpm --verifydb$/ {verify=NR}
          /^        dnf5 check$/ {check=NR} /grubby --set-default/ {grub=NR}
          /^scan_ok$/ {rescan=NR}
          /^audit_signatures$/ {if (NR > rescan && rescan && !audit) audit=NR}
          /\/usr\/libexec\/avalonos\/cis-apply$/ {cis=NR}
          END {exit !(pre && pre<key && key<scan && scan<db && db<upgrade && upgrade<verify && verify<check && check<grub && grub<rescan && rescan<audit && audit<cis)}
        ' "$main" || fail 'preflight, upgrade, and audit order'
        [ "$(grep -Ev '^[[:space:]]*(#|$)' "$main" | tail -n 1)" = 'rm -f /root/avalonos-sigcheck.py' ] || fail 'verifier removal is not last'
        awk '/^aide --init$/ {a=NR} /aide.db.new.gz/ {m=NR} /^\/usr\/libexec\/avalonos\/hardening-verify --write-marker$/ {h=NR} END {exit !(a && a<m && m<h)}' "$final" || fail 'finalization order'
        # Run the generator actually inlined into each rendered kickstart.
        awk '/^AV_MIN_DISK_GIB=/ {p=1} /^# Write a storage plan atomically/ {exit} p {print}' "$ks" > "$tmp/layout.sh"
        printf '\navalonos_layout vda 68719476736 "%s"\n' uefi >> "$tmp/layout.sh"
        bash "$tmp/layout.sh" > "$tmp/layout"
        for entry in '/boot:noatime,commit=30' '/:noatime,commit=30' '/var:nodev,nosuid,noatime,commit=30' '/var/tmp:nodev,nosuid,noexec,noatime,commit=30' '/var/log:nodev,nosuid,noexec,noatime,commit=30' '/var/log/audit:nodev,nosuid,noexec,noatime,commit=30' '/home:nodev,nosuid,noatime,commit=30'; do
            mount="${entry%%:*}"; options="${entry#*:}"
            awk -v m="$mount" -v o="--fsoptions=\"$options\"" '$2 == m && index($0,o) {found++} END {exit found != 1}' "$tmp/layout" || fail "mount $mount options"
        done
        grep -Fq 'logvol /var/log/audit ' "$tmp/layout" && grep -Fq -- '--mkfsoptions="-m 0"' "$tmp/layout" || fail 'audit reserve'
        rm -f "$main" "$hw" "$final"
    done
done
printf 'ks-one-reboot: all checks passed\n'
