#!/usr/bin/env bash
set -euo pipefail
ROOT="${AV_TEST_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
# The renderer uses a GNU sed spelling for deleting a shebang. Translate that
# one expression on BSD sed so the same product output can be tested on macOS.
if [ "$(uname -s)" = Darwin ]; then
 mkdir -p "$T/portable-bin"
 cat > "$T/portable-bin/sed" <<'SED'
#!/bin/bash
args=()
for arg in "$@"; do
    if [ "$arg" = '1{/^#!/d}' ]; then arg='1{/^#!/d
}'; fi
    args+=("$arg")
done
exec /usr/bin/sed "${args[@]}"
SED
 chmod +x "$T/portable-bin/sed"
 PATH="$T/portable-bin:$PATH"; export PATH
fi
pass=0; fails=0; skips=0
ok() { echo "ok    $*"; pass=$((pass+1)); }
nok() { echo "FAIL  $*"; fails=$((fails+1)); }
skip() { echo "SKIP  $*"; skips=$((skips+1)); }
check() { local label=$1; shift; if "$@" >"$T/check.out" 2>&1; then ok "$label"; else nok "$label"; sed 's/^/      /' "$T/check.out" | head -20; fi; }
GEN="$ROOT/kickstart/avalonos-storage-layout.sh"
PICK="$ROOT/kickstart/avalonos-diskpick.sh"
ERASE="$ROOT/kickstart/avalonos-erase-all-pre.sh"
# The table is independently calculated from the specification, including the
# hypothetical 31 GiB geometry; that row must still be refused by policy.
cat > "$T/table" <<'TABLE'
33285996544 29088 416 10240 5120 2048 2048 4096 5120
34359738368 30112 1440 10240 5120 2048 2048 4096 5120
38654705664 34208 5536 10240 5120 2048 2048 4096 5120
42949672960 38304 9576 10240 5120 2048 2048 4096 5176
64000000000 58380 14592 10240 5836 2048 2048 4096 19520
256000000000 241484 60368 28976 24148 4828 4828 9656 108680
1000000000000 951020 237752 32768 40960 8192 8192 12288 610868
TABLE
cat > "$T/layout-check.py" <<'PY'
import sys, shlex
path, bs, fw, table = sys.argv[1:]; b=int(bs)
d=b//1048576; bp=600 if fw=='uefi' else 1
v=(d-2-bp-2048-4)//4*4
spec=[('root','/',10240,12,32768,None),('var','/var',5120,10,40960,'nodev,nosuid'),('var_tmp','/var/tmp',2048,2,8192,'nodev,nosuid,noexec'),('var_log','/var/log',2048,2,8192,'nodev,nosuid,noexec'),('var_log_audit','/var/log/audit',4096,4,12288,'nodev,nosuid,noexec')]
sizes=[max(mi,min(ma,v*p//100)//4*4) for _,_,mi,p,ma,_ in spec]
r=max(0,min(v*25//100,v-sum(sizes)-5120))//4*4
home=(v-r-sum(sizes))//4*4
if fw=='uefi':
 rows=[list(map(int,l.split())) for l in open(table) if l.split()[0]==bs]
 if rows:
  assert rows[0][1:]==[v,r,*sizes,home], f'EXPECTED TABLE mismatch: {rows[0][1:]} vs {[v,r,*sizes,home]}'
lines=open(path).read().splitlines()
boot='part /boot/efi --fstype=efi --size=600 --ondisk=vda' if fw=='uefi' else 'part biosboot --fstype=biosboot --size=1 --ondisk=vda'
assert lines[:4]==[boot,'part /boot --fstype=ext4 --size=2048 --ondisk=vda --fsoptions="noatime,commit=30"','part pv.01 --fstype=lvmpv --size=1 --grow --ondisk=vda','volgroup avalonos --pesize=4096 pv.01'], lines[:4]
assert len(lines)==10, f'expected 10 lines, got {len(lines)}'
for line,(name,mount,mi,p,ma,opts),size in zip(lines[4:],spec+[('home','/home',5120,0,home,'nodev,nosuid')],sizes+[home]):
 tokens=shlex.split(line); expected=['logvol',mount,'--vgname=avalonos',f'--name={name}','--fstype=ext4',f'--size={mi}','--grow']
 if name!='home' or r>0: expected.append(f'--maxsize={size}')
 expected.append('--fsoptions=' + (opts + ',' if opts else '') + 'noatime,commit=30')
 if name=='var_log_audit': expected.append('--mkfsoptions=-m 0')
 assert tokens==expected, f'{name}: got {tokens}, expected {expected}'
 assert size>=mi and size<=ma and size%4==0
assert home>=5120 and sum(sizes)+home+r==v
if b==32*2**30 and fw=='uefi': assert 4.7 < 100*r/v < 4.9
elif b==36*2**30 and fw=='uefi': assert 16.1 < 100*r/v < 16.3
elif b>=40*2**30: assert r==(v*25//100)//4*4
assert not any(x in open(path).read().lower() for x in ['autopart','luks','--encrypted','--fstype=xfs','xfsprogs','logvol swap'])
PY
check 'packages include e2fsprogs' grep -qx 'e2fsprogs' "$ROOT/kickstart/packages.inc"
if ! grep -qx 'xfsprogs' "$ROOT/kickstart/packages.inc"; then ok 'packages do not include xfsprogs'; else nok 'packages do not include xfsprogs'; fi
validator=no
if [ -n "${AV_KSVALIDATOR:-}" ]; then validator=custom
elif command -v ksvalidator >/dev/null 2>&1; then validator=system; fi
validate() {
    if [ "$validator" = custom ]; then
        # AV_KSVALIDATOR is explicitly a shell command string, with FILE appended.
        bash -c "$AV_KSVALIDATOR \"\$1\"" _ "$1"
    else ksvalidator -v F44 "$1"; fi
}
validate_case() { if [ "$validator" = no ]; then skip 'ksvalidator (not installed)'; else check "$1" validate "$2"; fi; }
make_ks() { { printf 'ignoredisk --only-use=vda\nclearpart --drives=vda --all --initlabel\n'; cat "$1"; printf 'bootloader --location=mbr --boot-drive=vda\nrootpw --lock\n%%packages\n@core\n%%end\n'; } > "$2"; }
for bytes in 33285996544 34359738368 38654705664 42949672960 64000000000 256000000000 1000000000000; do
 for fw in uefi bios; do
    status=0; bash "$GEN" "$bytes" "$fw" >"$T/layout" 2>"$T/err" || status=$?
    if [ "$bytes" = 33285996544 ]; then
        if [ "$status" -eq 3 ] && [ ! -s "$T/layout" ] && [ -s "$T/err" ]; then ok "$bytes $fw refused with diagnostic"; else nok "$bytes $fw refusal (status $status)"; fi
        continue
    fi
    if [ "$status" -eq 0 ]; then
        check "$bytes $fw layout, independent arithmetic and prohibited options" python3 "$T/layout-check.py" "$T/layout" "$bytes" "$fw" "$T/table"
        make_ks "$T/layout" "$T/case.ks"; validate_case "$bytes $fw ksvalidator" "$T/case.ks"
    else nok "$bytes $fw generator exit $status"; cat "$T/err"; fi
 done
done
if [ "$validator" = no ]; then skip 'ksvalidator negative control'; else
 printf 'logvol / --name=root --fstype=ext4 --size=10240\nrootpw --lock\n%%packages\n@core\n%%end\n' > "$T/bad.ks"
 if validate "$T/bad.ks" >"$T/err" 2>&1; then nok 'ksvalidator rejects missing vgname'; else ok 'ksvalidator rejects missing vgname'; fi
fi
if [ -n "${AV_TEST_RENDERED_DIR:-}" ]; then renders=$AV_TEST_RENDERED_DIR; else
 renders="$T/rendered"; mkdir -p "$renders"
 render_root=$ROOT
 if [ ! -e "$ROOT/keys/RPM-GPG-KEY-avalonos" ]; then
    # Public snapshots omit signing keys the updates manifest builder needs.
    mkdir -p "$T/render-root"
    cp -R "$ROOT/scripts" "$ROOT/kickstart" "$T/render-root/"
    printf '#!/bin/bash\nprintf "%%s\n" "0000000000000000000000000000000000000000000000000000000000000000  fixture"\n' > "$T/render-root/scripts/build-updates-img.sh"
    chmod +x "$T/render-root/scripts/build-updates-img.sh"
    render_root=$T/render-root
 fi
 check 'render default kickstart' "$render_root/scripts/render-kickstart.sh" "$renders/ks.cfg"
 check 'render erase-all kickstart' "$render_root/scripts/render-kickstart.sh" --erase-all "$renders/ks-erase-all.cfg"
fi
# Extract only actual pre bodies, avoiding comments and other kickstart sections.
extract_pre() { awk '/^%pre([[:space:]]|$)/{n++;inpre=1;next} /^%end([[:space:]]|$)/{inpre=0} inpre && n==wanted{print}' wanted="$2" "$1"; }
for name in ks.cfg ks-erase-all.cfg; do
 f="$renders/$name"
 if [ ! -f "$f" ]; then nok "$name exists"; continue; fi
 # The disk picker still recognises existing XFS disks (*xfs* in describe); only the install filesystem is checked.
 if ! grep -Eiq -- '--fstype[= ]xfs|mkfs\.xfs|xfsprogs' "$f"; then ok "$name creates no xfs"; else nok "$name creates no xfs"; fi
 check "$name includes storage" grep -qx '%include /tmp/avalonos-storage.ks' "$f"
 if ! grep -Eiq '(^|[[:space:]])autopart([[:space:]]|$)|BASH_SOURCE' "$f"; then ok "$name no autopart or CLI block"; else nok "$name no autopart or CLI block"; fi
 if grep -m1 '^%pre' "$f" | grep -q 'avalonos-instguard.log'; then ok "$name guard first"; else nok "$name guard first"; fi
 count=$(grep -c '^%pre\([[:space:]]\|$\)' "$f" || true)
 for ((i=1;i<=count;i++)); do extract_pre "$f" "$i" > "$T/pre-$name-$i"; check "$name pre $i bash syntax" bash -n "$T/pre-$name-$i"; done
 if [ "$count" -ge 2 ] && grep -q '^avalonos_layout()' "$T/pre-$name-2"; then ok "$name layout in later pre"; else nok "$name layout in later pre"; fi
 if awk '/^%post([[:space:]]|$)/{p=1;next} /^%end([[:space:]]|$)/{p=0} p{print}' "$f" > "$T/post" && grep -Fq '/etc/systemd/system/tmp.mount.d/10-avalonos-cis.conf' "$T/post" && grep -Fxq 'Options=mode=1777,strictatime,nosuid,nodev,noexec,size=50%,nr_inodes=1m' "$T/post" && grep -Fq 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' "$T/post"; then ok "$name post tmp and shm settings"; else nok "$name post tmp and shm settings"; fi
done
if ! grep -Eq '^[[:space:]]*(zerombr|clearpart[[:space:]]+--all)([[:space:]]|$)' "$renders/ks.cfg"; then ok 'default has no global wipe directives'; else nok 'default has no global wipe directives'; fi
if grep -qx zerombr "$renders/ks-erase-all.cfg" && grep -qx 'clearpart --all --initlabel' "$renders/ks-erase-all.cfg" && ! grep -Eq '^[[:space:]]*ignoredisk([[:space:]]|$)' "$renders/ks-erase-all.cfg"; then ok 'erase-all global wipe directives and no ignoredisk'; else nok 'erase-all global wipe directives and no ignoredisk'; fi
mkdir -p "$T/bin" "$T/efi"
cat > "$T/bin/lsblk" <<'STUB'
#!/bin/bash
emit_inventory() {
    while read -r name size ro rm tran type; do
        [ -n "$name" ] || continue
        printf 'NAME="%s" SIZE="%s" RO="%s" RM="%s" TRAN="%s" TYPE="%s"\n'             "$name" "$size" "$ro" "$rm" "$tran" "$type"
    done < "$AV_FIXTURE"
}
case "$*" in *NAME,SIZE,RO,RM,TRAN,TYPE*) emit_inventory ;; esac
STUB
printf '#!/bin/bash\nexit 0\n' > "$T/bin/blkid"; cp "$T/bin/blkid" "$T/bin/findmnt"; chmod +x "$T/bin/"*
run_pre() { rm -f "$T/storage"; PATH="$T/bin:$PATH" AV_FIXTURE="$T/disks" AVALONOS_STORAGE_OUT="$T/storage" AVALONOS_SYS_EFI="$1" bash "$T/pre-ks-erase-all.cfg-2" >"$T/pre.out" 2>"$T/pre.err"; }
cat > "$T/disks" <<'DISKS'
/dev/vda 53687091200 0 0 virtio disk
/dev/vdb 107374182400 0 0 virtio disk
/dev/sr0 1073741824 0 1 sata rom
/dev/vdc 21474836480 0 0 virtio disk
/dev/vdd 214748364800 0 1 usb disk
/dev/vde 322122547200 1 0 virtio disk
DISKS
if run_pre "$T/efi" && grep -q '^bootloader .*--boot-drive=vdb\([[:space:]]\|$\)' "$T/storage" && grep -q '^part /boot/efi ' "$T/storage"; then ok 'erase-all selects largest eligible disk UEFI'; else nok 'erase-all selects largest eligible disk UEFI'; fi
if [ -f "$T/storage" ]; then
 grep -E '^(part |volgroup |logvol )' "$T/storage" | sed 's/--ondisk=vdb/--ondisk=vda/g' > "$T/erase-layout"
 check 'erase-all UEFI full layout' python3 "$T/layout-check.py" "$T/erase-layout" 107374182400 uefi "$T/table"
fi
if [ -f "$T/storage" ]; then { printf 'ignoredisk --only-use=vdb\nclearpart --drives=vdb --all --initlabel\n'; cat "$T/storage"; printf 'rootpw --lock\n%%packages\n@core\n%%end\n'; } > "$T/erase.ks"; validate_case 'erase-all output ksvalidator' "$T/erase.ks"; fi
cat > "$T/disks" <<'DISKS'
/dev/vdb 107374182400 0 0 virtio disk
/dev/vda 107374182400 0 0 virtio disk
DISKS
if run_pre "$T/missing-efi" && grep -q '^bootloader .*--boot-drive=vda\([[:space:]]\|$\)' "$T/storage" && grep -q '^part biosboot ' "$T/storage"; then ok 'erase-all tie break and BIOS'; else nok 'erase-all tie break and BIOS'; fi
if [ -f "$T/storage" ]; then
 grep -E '^(part |volgroup |logvol )' "$T/storage" > "$T/erase-layout"
 check 'erase-all BIOS full layout' python3 "$T/layout-check.py" "$T/erase-layout" 107374182400 bios "$T/table"
fi
cat > "$T/disks" <<'DISKS'
/dev/vda 21474836480 0 0 virtio disk
/dev/vdb 33285996544 0 0 virtio disk
DISKS
if run_pre "$T/efi"; then nok 'erase-all rejects undersized disks'; elif [ -s "$T/pre.err" ] && [ ! -e "$T/storage" ]; then ok 'erase-all rejects undersized disks'; else nok 'erase-all rejects undersized disks'; fi
# Picker write_storage(): run the real function (extracted) with a stubbed lsblk SIZE and the inlined generator.
{ sed -e '1{/^#!/d}' -e '/^set -uo pipefail$/d' -e '/^# AV-CLI-BEGIN/,/^# AV-CLI-END/d' "$GEN"
  sed -e '1{/^#!/d}' "$ROOT/kickstart/avalonos-lsblk.sh"
  sed -n '/^write_storage() {/,/^}/p' "$PICK"
  echo 'BOOTARGS="rhgb quiet audit=1 audit_backlog_limit=8192"; OUT="$AVALONOS_STORAGE_OUT"; write_storage "$1"'; } > "$T/pick-ws.sh"
cat > "$T/bin/lsblk" <<'STUB'
#!/bin/bash
case "$*" in *SIZE*) printf 'SIZE="%s"\n' "$AV_SIZE";; esac
STUB
run_ws() { rm -f "$T/ws.ks"; PATH="$T/bin:$PATH" AV_SIZE="$1" AVALONOS_STORAGE_OUT="$T/ws.ks" AVALONOS_SYS_EFI="$2" bash "$T/pick-ws.sh" /dev/vdz >"$T/ws.out" 2>"$T/ws.err"; }
if run_ws 42949672960 "$T/efi" && [ "$(sed -n 2,3p "$T/ws.ks")" = "$(printf 'ignoredisk --only-use=vdz\nclearpart --drives=vdz --all --initlabel')" ] \
   && grep -q '^part /boot/efi .*--ondisk=vdz' "$T/ws.ks" && grep -q '^logvol /home .*--maxsize=5176 ' "$T/ws.ks" && grep -q '^bootloader --location=mbr --boot-drive=vdz ' "$T/ws.ks" \
   && ! grep -Eq 'autopart|zerombr|clearpart --all$' "$T/ws.ks"; then ok 'picker write_storage: 40 GiB UEFI, drive-scoped clearpart, CIS layout, bootloader'; else nok 'picker write_storage: 40 GiB UEFI'; fi
if [ -f "$T/ws.ks" ]; then { grep -Ev '^#' "$T/ws.ks"; printf 'rootpw --lock\n%%packages\n@core\n%%end\n'; } > "$T/ws-full.ks"; validate_case 'picker output ksvalidator' "$T/ws-full.ks"; fi
if [ -f "$T/ws.ks" ]; then
 grep -E '^(part |volgroup |logvol )' "$T/ws.ks" | sed 's/--ondisk=vdz/--ondisk=vda/g' > "$T/pick-layout"
 check 'picker UEFI full layout' python3 "$T/layout-check.py" "$T/pick-layout" 42949672960 uefi "$T/table"
fi
if run_ws 33285996544 "$T/efi"; then nok 'picker write_storage refuses 31 GiB'; elif [ ! -e "$T/ws.ks" ] && grep -q 'at least 32 GiB' "$T/ws.err"; then ok 'picker write_storage refuses 31 GiB (nothing written)'; else nok 'picker write_storage refuses 31 GiB'; fi
if run_ws 34359738368 "$T/missing-efi" && grep -q '^part biosboot .*--ondisk=vdz' "$T/ws.ks"; then ok 'picker write_storage: 32 GiB BIOS'; else nok 'picker write_storage: 32 GiB BIOS'; fi
if [ -f "$T/ws.ks" ]; then
 grep -E '^(part |volgroup |logvol )' "$T/ws.ks" | sed 's/--ondisk=vdz/--ondisk=vda/g' > "$T/pick-layout"
 check 'picker BIOS full layout' python3 "$T/layout-check.py" "$T/pick-layout" 34359738368 bios "$T/table"
fi
if grep -Eq '^[[:space:]]*MIN_GIB=32([[:space:]#]|$)' "$PICK" && grep -q 'avalonos_layout ' "$PICK" && ! grep -Eq '(^|[[:space:]])autopart([[:space:]]|$)' "$PICK"; then ok 'picker calls layout, floor 32, no autopart'; else nok 'picker calls layout, floor 32, no autopart'; fi
floor_gen=$(sed -n 's/^AV_MIN_DISK_GIB=\([0-9]*\).*/\1/p' "$GEN"); floor_pick=$(sed -n 's/^MIN_GIB=\([0-9]*\).*/\1/p' "$PICK"); floor_erase=$(sed -n 's/^MIN_GIB=\([0-9]*\).*/\1/p' "$ERASE")
if [ -n "$floor_gen" ] && [ "$floor_gen" = "$floor_pick" ] && [ "$floor_gen" = "$floor_erase" ]; then ok 'disk floor constants agree'; else nok 'disk floor constants agree'; fi
for fn in installer_disks cmdarg; do
 sed -n "/^$fn() {/,/^}/p" "$PICK" > "$T/pick.fn"; sed -n "/^$fn() {/,/^}/p" "$ERASE" > "$T/erase.fn"
 if [ -s "$T/pick.fn" ] && cmp -s "$T/pick.fn" "$T/erase.fn"; then ok "$fn bodies identical"; else nok "$fn bodies identical"; fi
done
if grep -E '^[[:space:]]*chk .*ks\.cfg.*no zerombr' "$ROOT/scripts/verify-iso.sh" | grep -q 'clearpart --all' && grep -E '^[[:space:]]*chk .*ks-erase-all\.cfg' "$ROOT/scripts/verify-iso.sh" | grep -q 'grep -qx zerombr' && grep -E '^[[:space:]]*chk .*ks-erase-all\.cfg' "$ROOT/scripts/verify-iso.sh" | grep -q 'clearpart --all --initlabel'; then ok 'verify-iso retains wipe assertions'; else nok 'verify-iso retains wipe assertions'; fi
# P-L9-011: atomic fail-closed storage-plan writes; P-L10-011: /dev/shm replace
if grep -q 'av_write_storage_file()' "$GEN" && grep -q 'mv -f "$tmp" "$OUT"' "$GEN"; then
    ok 'generator defines atomic av_write_storage_file (temp + mv)'
else
    nok 'generator defines atomic av_write_storage_file (temp + mv)'
fi
if grep -q '| av_write_storage_file || return 1' "$PICK"; then
    ok 'picker write_storage uses av_write_storage_file and returns failure'
else
    nok 'picker write_storage uses av_write_storage_file and returns failure'
fi
# Preselect path must check the result (not write_storage then exit 0).
if awk '/avalonos.disk= preselection/,/^# ---- interactive picker/{print}' "$PICK" \
        | grep -q 'write_storage "$name" ||' \
    && awk '/avalonos.disk= preselection/,/^# ---- interactive picker/{print}' "$PICK" \
        | grep -q 'exit 1'; then
    ok 'preselect path checks write_storage and exits 1 on failure'
else
    nok 'preselect path checks write_storage and exits 1 on failure'
fi
if grep -q '| av_write_storage_file || fail ' "$ERASE"; then
    ok 'erase-all %pre uses av_write_storage_file and fails closed'
else
    nok 'erase-all %pre uses av_write_storage_file and fails closed'
fi

# Exercise av_write_storage_file (sourced from the generator, CLI stripped).
# shellcheck source=/dev/null
OUT_SAVE="${OUT:-}"
set +e
# The generator's CLI is only run when executed; sourcing defines the functions.
# shellcheck disable=SC1090
. "$GEN"
set -e
good="$T/good-plan.ks"
{
    echo 'volgroup avalonos --pesize=4096 pv.01'
    echo 'logvol / --vgname=avalonos --name=root --fstype=ext4 --size=10240 --grow --maxsize=10240'
    echo 'bootloader --location=mbr --boot-drive=vda'
} > "$T/good-src"
OUT="$T/installed.ks"; rm -f "$OUT"
if av_write_storage_file <"$T/good-src" && [ -s "$OUT" ] && cmp -s "$T/good-src" "$OUT"; then
    ok 'av_write_storage_file installs a complete plan'
else
    nok 'av_write_storage_file installs a complete plan'
fi
# Stale OUT must stay unchanged when a later write is rejected as partial.
printf 'stale-plan\n' > "$OUT"
if ! printf 'volgroup avalonos only\n' | av_write_storage_file 2>"$T/partial.err"; then
    if [ "$(cat "$OUT")" = "stale-plan" ] && grep -q 'partial' "$T/partial.err"; then
        ok 'av_write_storage_file rejects a partial plan and leaves the previous include in place'
    else
        nok 'av_write_storage_file rejects a partial plan and leaves the previous include in place'
    fi
else
    nok 'av_write_storage_file rejects a partial plan'
fi
rm -f "$OUT"
if ! : | av_write_storage_file 2>"$T/empty.err"; then
    if [ ! -e "$OUT" ] && grep -q 'empty' "$T/empty.err"; then
        ok 'av_write_storage_file rejects an empty plan and does not create $OUT'
    else
        nok 'av_write_storage_file rejects an empty plan and does not create $OUT'
    fi
else
    nok 'av_write_storage_file rejects an empty plan'
fi
# A regular-file parent forces ENOTDIR even for root.
: > "$T/nowrite"
OUT="$T/nowrite/ks"
if ! av_write_storage_file <"$T/good-src" 2>"$T/nowrite.err"; then
    if [ ! -e "$OUT" ]; then
        ok 'av_write_storage_file fails closed when the include cannot be written'
    else
        nok 'av_write_storage_file fails closed when the include cannot be written (file appeared)'
    fi
else
    nok 'av_write_storage_file fails closed when the include cannot be written'
fi
# Erase-all body: force the same write failure via AVALONOS_STORAGE_OUT.
# Re-extract erase-all %pre from a fresh render if we have one, else from tree render.
# The existing $T/pre-ks-erase-all.cfg-2 may already be in this test's temp.
if [ -f "${renders:-}/ks-erase-all.cfg" ] || [ -n "${renders:-}" ]; then
    :
fi
# Use the already-extracted erase-all pre (created above) if present.
if [ -f "$T/pre-ks-erase-all.cfg-2" ]; then
    rm -f "$T/storage"
    if PATH="$T/bin:$PATH" AV_FIXTURE="$T/disks" AVALONOS_STORAGE_OUT="$T/nowrite/erase.ks" AVALONOS_SYS_EFI="$T/efi" \
        bash "$T/pre-ks-erase-all.cfg-2" >"$T/erase-fail.out" 2>"$T/erase-fail.err"; then
        nok 'erase-all %pre exits non-zero when the include cannot be written'
    else
        if [ ! -e "$T/nowrite/erase.ks" ] && [ ! -e "$T/storage" ]; then
            ok 'erase-all %pre exits non-zero when the include cannot be written (no file left)'
        else
            nok 'erase-all %pre exits non-zero when the include cannot be written (no file left)'
        fi
    fi
fi

# P-L10-011: /dev/shm line is replaced, not skipped.
KS="$ROOT/kickstart/AvalonOS.ks"
if grep -q 'AVALONOS_SHM_FSTAB_BEGIN' "$KS" && ! grep -q '|| echo '"'"'tmpfs /dev/shm' "$KS"; then
    ok 'kickstart %post no longer skips an existing /dev/shm fstab line'
else
    nok 'kickstart %post no longer skips an existing /dev/shm fstab line'
fi
# Run the rewrite from the kickstart against a temp fstab (path substituted in a copy).
awk '/AVALONOS_SHM_FSTAB_BEGIN/{p=1;next} /AVALONOS_SHM_FSTAB_END/{p=0} p' "$KS" \
    | sed "s|/etc/fstab|$T/fstab|g" > "$T/shm-rewrite.sh"
printf '%s\n' \
    '# keep me' \
    'tmpfs /dev/shm tmpfs defaults 0 0' \
    '/dev/mapper/root / ext4 defaults 0 1' > "$T/fstab"
if bash "$T/shm-rewrite.sh" && \
    grep -qx '# keep me' "$T/fstab" && \
    grep -qx '/dev/mapper/root / ext4 defaults 0 1' "$T/fstab" && \
    grep -qx 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' "$T/fstab" && \
    test "$(grep -c '/dev/shm' "$T/fstab")" = 1 && \
    ! grep -qx 'tmpfs /dev/shm tmpfs defaults 0 0' "$T/fstab"; then
    ok '/dev/shm rewrite replaces a weaker existing line and keeps other entries'
else
    nok '/dev/shm rewrite replaces a weaker existing line and keeps other entries'
    sed 's/^/      /' "$T/fstab" 2>/dev/null | head
fi
rm -f "$T/fstab"
if bash "$T/shm-rewrite.sh" && grep -qx 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' "$T/fstab"; then
    ok '/dev/shm rewrite adds the CIS line when fstab has no /dev/shm entry'
else
    nok '/dev/shm rewrite adds the CIS line when fstab has no /dev/shm entry'
fi

# Exec bits on the new kickstart generator / erase-all / layout test
for s in "$GEN" "$ERASE" "$ROOT/testing/offline/partition-layout-test.sh"; do
    if mode=$(stat -c '%a' "$s" 2>/dev/null); then
        :
    else
        mode=$(stat -f '%Lp' "$s")
    fi
    mode=$(printf '%s' "$mode" | tr -d '[:space:]')
    if [ -x "$s" ] && [ "$mode" = 755 ]; then ok "$(basename "$s") mode 0755"
    else nok "$(basename "$s") mode 0755 (got $mode)"; fi
done

echo "partition-layout-test: $pass passed, $fails failed, $skips skipped"
[ "$fails" -eq 0 ]
