#!/usr/bin/env bash
# Build the AvalonOS RPMs and a dnf repo from them.
#   build-rpms.sh TOPDIR REPODIR
# TOPDIR: rpmbuild work tree (created); REPODIR: output repo (createrepo_c).
# Reproducible: Source0 is a sorted tar with mtimes = SOURCE_DATE_EPOCH, and
# rpmbuild clamps file mtimes / build time to it. Grammar tarballs for the
# parser RPM and the language-server release files for the LSP RPM are
# fetched once into $AVALONOS_CACHE and checked against
# packaging/rpm/nvim-parsers.sha256 / nvim-lsp.sha256.
# Signing: not done here (the private key never leaves the build machine).
# scripts/sign-rpms.sh signs the RPMs and repomd.xml there; build-iso.sh
# refuses unsigned repos (scripts/check-signatures.sh).
# AVALONOS_TEST_BUILD=1 (QA test builds only; default 0 = release): also put
# testing/testseed in Source0 and build avalonos-testseed (rpmbuild --with
# testseed). Release builds contain no test-seed code at all.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ $# -eq 2 ] || { echo "usage: $0 TOPDIR REPODIR" >&2; exit 2; }
TOP="$1"; REPO="$2"
CACHE="${AVALONOS_CACHE:-$ROOT/cache}/grammars"
EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 0)}"
export SOURCE_DATE_EPOCH="$EPOCH"
SPEC="$ROOT/packaging/rpm/avalonos.spec"
VER="$(awk '/^Version:/ {print $2; exit}' "$SPEC")"
[[ "$VER" =~ ^[0-9]+(\.[0-9]+)*$ ]] || { echo "build-rpms: invalid Version in $SPEC" >&2; exit 1; }
RS_SPEC="$ROOT/packaging/rpm/avalonos-rs.spec"
RS_VER="$(awk '/^Version:/ {print $2; exit}' "$RS_SPEC")"
[[ "$RS_VER" =~ ^[0-9]+(\.[0-9]+)*$ ]] || { echo "build-rpms: invalid Version in $RS_SPEC" >&2; exit 1; }
TEST_BUILD="${AVALONOS_TEST_BUILD:-0}"
if [[ ${AVALONOS_TEST_REPO_BASEURL+x} ]]; then
    echo "build-rpms: AVALONOS_TEST_REPO_BASEURL is no longer supported" >&2; exit 2
fi
case "$TEST_BUILD" in
    0) WITH=(--without testseed); TESTSRC=() ;;
    1) WITH=(--with testseed); TESTSRC=(testing/testseed)
       echo "build-rpms: AVALONOS_TEST_BUILD=1: QA TEST BUILD (avalonos-testseed included); never release this repo" >&2 ;;
    *) echo "build-rpms: AVALONOS_TEST_BUILD must be 0 or 1" >&2; exit 2 ;;
esac
# Source0 carries only the public key of this build kind (P-L11): release =
# production key, test = TEST key; the spec ships that one file.
# shellcheck source=scripts/avalonos-keys.sh
. "$ROOT/scripts/avalonos-keys.sh"

rm -rf "$TOP" "$REPO"; mkdir -p "$TOP"/{SOURCES,SPECS,BUILD,RPMS,SRPMS} "$REPO" "$CACHE"

# ---- Source0: the AvalonOS tree --------------------------------------------
stage="$(mktemp -d)"
ACTIVE_DL_DIR=""
cleanup() {
    local rc=$?
    if [ -n "${ACTIVE_DL_DIR:-}" ]; then
        if rm -rf -- "$ACTIVE_DL_DIR"; then
            ACTIVE_DL_DIR=""
        else
            echo "build-rpms: cleanup warning" >&2
            true
        fi
    fi
    if [ -n "${stage:-}" ]; then
        rm -rf -- "$stage" || { echo "build-rpms: cleanup warning" >&2; true; }
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$stage/avalonos-$VER"
(cd "$ROOT" && cp -a --parents LICENSE README.md INDEX.md How-to-Install.md docs overlay autotyper \
    kickstart/AvalonOS.ks kickstart/packages.inc packaging/rpm/50-avalonos-optimize.conf packaging/sc-helper packaging/integrity packaging/polkit-agent packaging/dnf-config-scan packaging/rpm/80-avalonos.preset packaging/rpm/80-avalonos-integrity.preset packaging/rpm/79-avalonos-libdnf5.preset packaging/rpm/avalonos.repo.in scripts/tailwhip \
    rust/sc-helper/data/systemd/avalonos-libdnf5-state-repair.path rust/sc-helper/data/systemd/avalonos-libdnf5-state-repair.service \
    ${TESTSRC[@]+"${TESTSRC[@]}"} \
    "$stage/avalonos-$VER/")
mkdir -p "$stage/avalonos-$VER/keys"
install -m 0644 "$AV_KEY_FILE" "$stage/avalonos-$VER/keys/$AV_KEY_NAME"
find "$stage" -name __pycache__ -prune -exec rm -rf {} +
tar -C "$stage" --sort=name --mtime="@$EPOCH" --clamp-mtime --owner=0 --group=0 --numeric-owner \
    --no-selinux --no-xattrs --no-acls --format=gnu -cf - "avalonos-$VER" \
    | gzip -n -9 > "$TOP/SOURCES/avalonos-$VER.tar.gz"

# Rust Source0 contains the workspace (with its lockfile) and test-only fixtures.
# Pin rust/cargo 1.100.0; install the generated SRPM's dependencies first
# using scripts/rust-builddeps.sh. Run rpmbuild in a network-disabled build root.
[ -f "$ROOT/rust/Cargo.lock" ] || { echo "build-rpms: Rust Cargo.lock missing" >&2; exit 1; }
# Layout: avalonos-rs-$RS_VER/rust/ (workspace) plus the read-only files its tests
# read via ../../ (fixtures, niri config, palette env/css, waybar style.css, Update Center
# launcher, polkit rules, dnf drop-in, avalonos.spec).
mkdir -p "$stage/avalonos-rs-$RS_VER/rust"
cp -a "$ROOT/rust/." "$stage/avalonos-rs-$RS_VER/rust/"
rm -rf "$stage/avalonos-rs-$RS_VER/rust/target"
(cd "$ROOT" && tar -cf - testing/offline/fixtures/rust-parity overlay/etc/niri/config.kdl \
    overlay/usr/share/AvalonOS/palette.env overlay/usr/share/AvalonOS/palette.css \
    overlay/etc/xdg/avalonos/waybar/style.css overlay/usr/bin/avalonos-update-center-launch \
    overlay/usr/share/polkit-1/rules.d \
    overlay/usr/share/dnf5/libdnf.conf.d/50-avalonos-update-center.conf packaging/rpm/avalonos.spec \
    installer/updates/etc/anaconda.repos.d/avalonos-rpmfusion.repo kickstart/AvalonOS.ks) \
    | tar -C "$stage/avalonos-rs-$RS_VER" -xf -
tar -C "$stage" --sort=name --mtime="@$EPOCH" --clamp-mtime --owner=0 --group=0 --numeric-owner \
    --no-selinux --no-xattrs --no-acls --format=gnu -cf - "avalonos-rs-$RS_VER" \
    | gzip -n -9 > "$TOP/SOURCES/avalonos-rs-$RS_VER.tar.gz"

# ---- pinned upstream sources (parsers, language servers) ---------------------
# Each spec's sources are fetched once into the cache and must match the
# sha256 list next to it, else the build stops.
SPECS=(avalonos-rs.spec avalonos-autotyper.spec avalonos.spec avalonos-nvim-parsers.spec avalonos-nvim-lsp.spec avalonos-scap-l2.spec)
# Prebuilt AvalonOS-SCAP-content artifacts, pinned in packaging/rpm/scap-l2.sha256.
# openscap-scanner is required for the package %check (oscap ds/xccdf validate).
command -v oscap >/dev/null || { echo "build-rpms: oscap (Fedora package openscap-scanner) is required to build avalonos-scap-l2" >&2; exit 1; }
while read -r sum file; do
    [ -n "${sum:-}" ] && [ -n "${file:-}" ] || continue
    echo "$sum  $ROOT/packaging/rpm/scap-l2/$file" | sha256sum -c --quiet \
        || { echo "build-rpms: checksum mismatch: scap-l2/$file" >&2; exit 1; }
    cp -p "$ROOT/packaging/rpm/scap-l2/$file" "$TOP/SOURCES/"
done < "$ROOT/packaging/rpm/scap-l2.sha256"
fetch_pinned() {  # SPEC SHA256FILE
    local spec="$ROOT/packaging/rpm/$1" sums="$ROOT/packaging/rpm/$2" sum file url part dl_dir
    while read -r sum file; do
        if ! echo "$sum  $CACHE/$file" | sha256sum -c --quiet 2>/dev/null; then
            url="$(rpmspec -P "$spec" 2>/dev/null | awk '/^Source[0-9]+:/ {print $2}' | grep -F -m1 "/${file%.tar.gz}" || true)"
            url="${url%%#*}"
            [ -n "$url" ] || { echo "build-rpms: no Source URL for $file in $1" >&2; exit 1; }
            dl_dir="$(mktemp -d "$CACHE/.dl.XXXXXX")"
            ACTIVE_DL_DIR="$dl_dir"
            chmod 0700 "$dl_dir"
            part="$dl_dir/$file.part"
            if ! curl --proto '=https' --tlsv1.2 -fsSL -o "$part" "$url"; then
                exit 1
            fi
            if ! echo "$sum  $part" | sha256sum -c --quiet; then
                echo "build-rpms: checksum mismatch: $file" >&2
                exit 1
            fi
            mv -f -- "$part" "$CACHE/$file"
            rm -rf -- "$dl_dir"
            ACTIVE_DL_DIR=""
        fi
        cp -p "$CACHE/$file" "$TOP/SOURCES/"
    done < "$sums"
}
fetch_pinned avalonos-nvim-parsers.spec nvim-parsers.sha256
fetch_pinned avalonos-nvim-lsp.spec nvim-lsp.sha256
# P-I33 / P-I116: the parsers and lsp specs verify their sha256 lists in %%prep.
cp -p "$ROOT/packaging/rpm/nvim-parsers.sha256" "$TOP/SOURCES/"
cp -p "$ROOT/packaging/rpm/nvim-lsp.sha256" "$TOP/SOURCES/"

# ---- rpmbuild ------------------------------------------------------------------
for s in "${SPECS[@]}"; do
    cp "$ROOT/packaging/rpm/$s" "$TOP/SPECS/"
done
# SRPMs record the mtimes of the spec and sources: pin them too.
touch -h -d "@$EPOCH" "$TOP"/SOURCES/* "$TOP"/SPECS/*
for s in "${SPECS[@]}"; do
    rpmbuild -ba "$TOP/SPECS/$s" "${WITH[@]}" \
        --define "_topdir $TOP" \
        --define "use_source_date_epoch_as_buildtime 1" \
        --define "clamp_mtime_to_source_date_epoch 1" \
        --define "_buildhost avalonos-build"
done
find "$TOP/RPMS" -name '*.rpm' ! -name '*-debuginfo-*' ! -name '*-debugsource-*' -exec cp -p {} "$REPO/" \;
# primary.xml records each RPM's file mtime: pin it.
find "$REPO" -name '*.rpm' -exec touch -h -d "@$EPOCH" {} +
if [ "$TEST_BUILD" = 0 ] && compgen -G "$REPO/avalonos-testseed-*" >/dev/null; then
    echo "build-rpms: release build produced avalonos-testseed" >&2; exit 1
fi
compgen -G "$REPO/avalonos-scap-l2-*" >/dev/null \
    || { echo "build-rpms: avalonos-scap-l2 missing from the ISO repo" >&2; exit 1; }
compgen -G "$REPO/avalonos-autotyper-*.rpm" >/dev/null \
    || { echo "build-rpms: avalonos-autotyper missing from the ISO repo" >&2; exit 1; }
createrepo_c --quiet --revision "$EPOCH" --set-timestamp-to-revision "$REPO"
echo "build-rpms: $(find "$REPO" -name '*.rpm' | wc -l) RPMs in $REPO"
