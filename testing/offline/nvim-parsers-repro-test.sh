#!/usr/bin/env bash
# QA L-1: the avalonos-nvim-parsers RPM must not depend on the build directory.
# Cause: -flto names file-local symbols "parser.c.<hash>" from the build
# directory and the debug info records it, so the ld build-id differed per
# build directory. Fix: -frandom-seed and -ffile-prefix-map in the spec.
#   Static part: always runs (offline, no tools needed).
#   Live part:   builds the RPM in two different directories and compares the
#                payload; needs rpmbuild, gcc and the pinned grammar tarballs
#                in $AVALONOS_CACHE/grammars (else it is skipped, not failed).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SPEC="$ROOT/packaging/rpm/avalonos-nvim-parsers.spec"
pass=0; fails=0; skip=""
ok()  { echo "ok    $*"; pass=$((pass+1)); }
nok() { echo "FAIL  $*"; fails=$((fails+1)); }

grep -qE '^[[:space:]]+gcc .*-frandom-seed=' "$SPEC" && ok "spec gcc line has a fixed -frandom-seed" || nok "spec gcc line lacks -frandom-seed"
grep -qE '^[[:space:]]+gcc .*-ffile-prefix-map="\$PWD"=\.' "$SPEC" && ok "spec gcc line maps the build directory (-ffile-prefix-map)" || nok "spec gcc line lacks -ffile-prefix-map"
grep -qE '^%undefine _debugsource_packages' "$SPEC" && ok "spec drops the empty -debugsource package" || nok "spec does not undefine _debugsource_packages"
# No date, time or random value may be baked into the build.
if grep -nE '__DATE__|__TIME__|\$RANDOM|\$\(date|mktemp' "$SPEC" >/dev/null; then nok "spec uses a date, time or random value"; else ok "spec uses no date, time or random value"; fi
# NVR is 0.1.0-4 (the reproducible rebuild; nvim-lsp stays 0.1.0-2).
[ "$(awk '/^Version:/ {print $2; exit}' "$SPEC")" = 0.1.0 ] && [ "$(awk '/^Release:/ {print $2; exit}' "$SPEC")" = '4%{?dist}' ] && ok "nvim-parsers is 0.1.0-4" || nok "nvim-parsers is not 0.1.0-4"
lsp="$ROOT/packaging/rpm/avalonos-nvim-lsp.spec"
if [ "$(awk '/^Version:/ {print $2; exit}' "$lsp")" = 0.1.0 ] && [ "$(awk '/^Release:/ {print $2; exit}' "$lsp")" = '2%{?dist}' ]; then
    ok "nvim-lsp stays 0.1.0-2"
else
    nok "nvim-lsp version/release changed"
fi

CACHE="${AVALONOS_CACHE:-$ROOT/cache}/grammars"
sums="$ROOT/packaging/rpm/nvim-parsers.sha256"
live_ok=1
command -v rpmbuild >/dev/null && command -v gcc >/dev/null || live_ok=0
if [ "$live_ok" = 1 ]; then
    while read -r sum file; do
        echo "$sum  $CACHE/$file" | sha256sum -c --quiet 2>/dev/null || live_ok=0
    done < "$sums"
fi
if [ "$live_ok" = 0 ]; then
    echo "skip  live double build (needs rpmbuild, gcc and the pinned grammar tarballs in $CACHE)"; skip=1
else
    T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
    build() {  # TOPDIR
        mkdir -p "$1"/{SOURCES,SPECS,BUILD,RPMS,SRPMS}
        while read -r _ file; do cp -p "$CACHE/$file" "$1/SOURCES/"; done < "$sums"
        cp -p "$sums" "$1/SOURCES/"
        cp "$SPEC" "$1/SPECS/"
        touch -h -d @0 "$1"/SOURCES/* "$1"/SPECS/*
        SOURCE_DATE_EPOCH=0 rpmbuild -bb "$1/SPECS/avalonos-nvim-parsers.spec" --define "_topdir $1" \
            --define "use_source_date_epoch_as_buildtime 1" --define "clamp_mtime_to_source_date_epoch 1" \
            --define "_buildhost avalonos-build" >"$1/build.log" 2>&1 || { nok "rpmbuild failed in $1 (see $1/build.log)"; cat "$1/build.log" | tail -20; return 1; }
        # payload view: path, size, digest, mode, mtime of every file (build-id links included)
        rpm -qp --dump "$1"/RPMS/*/avalonos-nvim-parsers-0.1.0-*.rpm | sort > "$1/dump"
        rpm -qp --provides "$1"/RPMS/*/avalonos-nvim-parsers-0.1.0-*.rpm | sort > "$1/provides"
    }
    build "$T/one/a" && build "$T/second-longer-path/b/c" || true
    if [ -s "$T/one/a/dump" ] && [ -s "$T/second-longer-path/b/c/dump" ]; then
        if cmp -s "$T/one/a/dump" "$T/second-longer-path/b/c/dump"; then ok "payload (every file digest, build-id links included) identical across two build directories"; else nok "payload differs across build directories"; diff "$T/one/a/dump" "$T/second-longer-path/b/c/dump" | head; fi
        cmp -s "$T/one/a/provides" "$T/second-longer-path/b/c/provides" && ok "provides identical" || nok "provides differ"
        n="$(wc -l < "$T/one/a/dump")"; [ "$n" -ge 33 ] && ok "payload lists $n files (11 parsers, revisions, licences, build-id links)" || nok "payload has only $n files"
        nvr=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}' "$T/one/a"/RPMS/*/avalonos-nvim-parsers-0.1.0-*.rpm)
        case "$nvr" in avalonos-nvim-parsers-0.1.0-4.*) ok "built NVR is $nvr" ;; *) nok "built NVR is $nvr (want avalonos-nvim-parsers-0.1.0-4.*)" ;; esac
    fi
    # Same TOPDIR, twice: the whole RPM (not just the payload) must be byte-identical.
    rm -rf "$T/fixed"
    build "$T/fixed" && cp -p "$T/fixed"/RPMS/*/avalonos-nvim-parsers-0.1.0-4*.rpm "$T/fixed-first.rpm"
    rm -rf "$T/fixed"
    if build "$T/fixed" && cmp -s "$T/fixed-first.rpm" "$T/fixed"/RPMS/*/avalonos-nvim-parsers-0.1.0-4*.rpm; then
        ok "two builds in a fixed directory are byte-identical ($(sha256sum "$T/fixed-first.rpm" | awk '{print $1}'))"
    else
        nok "two builds in a fixed directory are not byte-identical"
        sha256sum "$T/fixed-first.rpm" "$T/fixed"/RPMS/*/avalonos-nvim-parsers-0.1.0-4*.rpm 2>/dev/null || true
    fi
fi
echo "nvim-parsers-repro: $pass ok, $fails failed${skip:+, live part skipped}"
[ "$fails" = 0 ]
