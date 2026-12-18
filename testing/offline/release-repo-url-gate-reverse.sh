#!/usr/bin/env bash
# Reverse checks for release-repo-url-gate.sh.
# Default: build synthetic RPM sets with rpmbuild (no network) and assert the gate.
# --real RELEASE_REPO TEST_REPO: the same four acceptance assertions on built trees.
# Exits: 0 pass, 1 fail, 2 usage, 77 rpmbuild missing.
set -euo pipefail
export PATH='/usr/sbin:/usr/bin' LC_ALL='C'

usage() {
    printf '%s\n' 'usage: release-repo-url-gate-reverse.sh [--real RELEASE_REPO TEST_REPO]' >&2
    exit 2
}

die() {
    printf '%s\n' "$1" >&2
    exit 1
}

tmp=
cleanup() {
    local status=$?
    if [[ -n "$tmp" ]]; then
        rm -rf -- "$tmp" || {
            printf '%s\n' 'FAIL temp cleanup' >&2
            if (( status == 0 )); then
                status=1
            fi
        }
    fi
    exit "$status"
}
trap cleanup EXIT

here=$(cd -- "$(dirname -- "$0")" && pwd) || exit 1
gate="${here}/release-repo-url-gate.sh"
if [[ ! -f "$gate" || -L "$gate" || ! -r "$gate" ]]; then
    die 'FAIL release-repo-url-gate.sh missing'
fi
if [[ ! -x /usr/bin/bash ]]; then
    die 'FAIL /usr/bin/bash missing'
fi

failures=0

# expected is zero, nonzero, or failtext (nonzero and the gate output contains FAIL).
# rc other than 0 or 1 is a broken gate invocation, not a content decision.
assert_gate() {
    local label=$1
    local expect=$2
    shift 2
    local rc=0
    local out
    out=$(/usr/bin/bash "$gate" "$@" 2>&1) || rc=$?
    if (( rc != 0 && rc != 1 )); then
        printf 'FAIL %s (unexpected gate rc=%s)\n' "$label" "$rc"
        printf '%s\n' "$out"
        failures=$((failures + 1))
        return 0
    fi
    case "$expect" in
        zero)
            if (( rc != 0 )); then
                printf 'FAIL %s (rc=%s)\n' "$label" "$rc"
                printf '%s\n' "$out"
                failures=$((failures + 1))
                return 0
            fi
            printf 'ok   %s\n' "$label"
            ;;
        nonzero)
            if (( rc == 0 )); then
                printf 'FAIL %s (expected nonzero)\n' "$label"
                printf '%s\n' "$out"
                failures=$((failures + 1))
                return 0
            fi
            printf 'ok   %s (rc=%s)\n' "$label" "$rc"
            ;;
        failtext)
            if (( rc == 0 )); then
                printf 'FAIL %s (expected nonzero)\n' "$label"
                printf '%s\n' "$out"
                failures=$((failures + 1))
                return 0
            fi
            case "$out" in
                *FAIL*)
                    printf 'ok   %s (rc=%s)\n' "$label" "$rc"
                    ;;
                *)
                    printf 'FAIL %s (rc=%s, output missing FAIL)\n' "$label" "$rc"
                    printf '%s\n' "$out"
                    failures=$((failures + 1))
                    ;;
            esac
            ;;
        *)
            die 'FAIL bad assertion class'
            ;;
    esac
    return 0
}

four_assertions() {
    local release_dir=$1
    local test_dir=$2
    assert_gate 'release set in release mode' zero "$release_dir"
    assert_gate 'TEST set with --test-build' zero "$test_dir" --test-build
    assert_gate 'TEST set with testseed in release mode' failtext "$test_dir"
    assert_gate 'release set with --test-build' zero "$release_dir" --test-build
}

finish() {
    if (( failures != 0 )); then
        exit 1
    fi
    printf '%s\n' 'ok   release-repo-url-gate-reverse'
    exit 0
}

valid_repo_dir() {
    local d=$1
    [[ -n "$d" && "$d" != -* && "$d" != *$'\n'* && -d "$d" ]]
}

allow_name() {
    [[ "$1" =~ ^[A-Za-z0-9+_.-]+$ ]]
}

write_bytes() {
    local path=$1
    shift
    printf '%s\n' "$@" > "$path" || exit 1
    chmod 0644 -- "$path" || exit 1
}

count_rpms() {
    local dir=$1
    local expect=$2
    local list="${tmp}/rpmlist"
    local count=0
    local rpmfile
    find "$dir" -type f -name '*.rpm' -print0 > "$list" || exit 1
    while IFS= read -r -d '' rpmfile; do
        count=$((count + 1))
        if (( count > expect )); then
            die 'FAIL fixture RPM count'
        fi
    done < "$list"
    if (( count != expect )); then
        die 'FAIL fixture RPM count'
    fi
}

build_one() {
    local name=$1
    local dest_path=$2
    local staged=$3
    shift 3
    local src_base=${dest_path##*/}
    local dest_dir=${dest_path%/*}
    local spec="${tmp}/top/SPECS/${name}.spec"
    local source="${tmp}/top/SOURCES/${src_base}"
    local list="${tmp}/rpmlist"
    local count=0
    local rpmfile=
    local built=
    local base=
    local listed=
    local got=
    local dest
    if (( $# < 1 )); then
        die 'FAIL no fixture destination'
    fi
    allow_name "$name" || die 'FAIL fixture RPM name not allowed'
    [[ "$dest_path" =~ ^/[A-Za-z0-9._/-]+$ ]] || die 'FAIL fixture payload path not allowed'
    [[ "$src_base" =~ ^[A-Za-z0-9._-]+$ ]] || die 'FAIL fixture source name not allowed'
    [[ "$dest_dir" == /* ]] || die 'FAIL fixture payload directory not allowed'
    cp -p -- "$staged" "$source" || exit 1
    cat > "$spec" <<EOF || exit 1
Name: ${name}
Version: 1
Release: 1
Summary: Synthetic fixture for the release repository URL gate
License: MIT
BuildArch: noarch

%description
Synthetic fixture for the release repository URL gate.

%install
mkdir -p "%{buildroot}${dest_dir}"
cp -p -- "%{_sourcedir}/${src_base}" "%{buildroot}${dest_path}"

%files
${dest_path}
EOF
    find "${tmp}/top/RPMS" -type f -name '*.rpm' -delete || exit 1
    local rc=0
    "$rpmbuild_bin" -bb --define "_topdir ${tmp}/top" "$spec" >"${tmp}/rpmbuild.log" 2>&1 || rc=$?
    if (( rc != 0 )); then
        printf '%s\n' 'FAIL rpmbuild' >&2
        cat "${tmp}/rpmbuild.log" >&2 || exit 1
        exit 1
    fi
    find "${tmp}/top/RPMS" -type f -name '*.rpm' -print0 > "$list" || exit 1
    while IFS= read -r -d '' rpmfile; do
        count=$((count + 1))
        built=$rpmfile
        if (( count > 1 )); then
            die 'FAIL rpmbuild produced more than one RPM'
        fi
    done < "$list"
    if (( count != 1 )) || [[ -z "$built" ]]; then
        printf '%s\n' 'FAIL rpmbuild produced no RPM' >&2
        cat "${tmp}/rpmbuild.log" >&2 || exit 1
        exit 1
    fi
    base=${built##*/}
    [[ "$base" =~ ^[A-Za-z0-9._+-]+$ && "$base" == "${name}-"*'.rpm' ]] || die 'FAIL unexpected RPM filename'
    listed=$(rpm -qpl --nosignature -- "$built") || exit 1
    [[ "$listed" == "$dest_path" ]] || die 'FAIL built RPM payload'
    got=$(rpm -qp --nosignature --qf '%{NAME}' -- "$built") || exit 1
    [[ "$got" == "$name" ]] || die 'FAIL built RPM name'
    for dest in "$@"; do
        cp -p -- "$built" "${dest}/${base}" || exit 1
    done
}

run_synthetic() {
    local release_url='https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/'
    local test_url='http://10.0.2.2:18080/repo/$releasever/$basearch/'
    local prod_gpg='file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos'
    local stage release_repo test_repo http_repo leak_repo weak_repo testseed_repo empty_repo
    local release_file test_file weak_file policy_file leak_file testseed_file
    rpmbuild_bin=$(command -v rpmbuild 2>/dev/null) || {
        printf '%s\n' 'SKIP: rpmbuild missing'
        exit 77
    }
    case "$rpmbuild_bin" in
        /usr/bin/rpmbuild|/usr/sbin/rpmbuild) ;;
        *) die 'FAIL rpmbuild path not allowed' ;;
    esac
    tmp=$(mktemp -d) || exit 1
    stage="${tmp}/stage"
    release_repo="${tmp}/repos/release"
    test_repo="${tmp}/repos/test"
    http_repo="${tmp}/repos/http"
    leak_repo="${tmp}/repos/leak"
    weak_repo="${tmp}/repos/gpgcheck0"
    testseed_repo="${tmp}/repos/testseed"
    empty_repo="${tmp}/repos/empty"
    mkdir -p -- "$stage" "$release_repo" "$test_repo" "$http_repo" "$leak_repo" "$weak_repo" "$testseed_repo" "$empty_repo" \
        "${tmp}/top/BUILD" "${tmp}/top/BUILDROOT" "${tmp}/top/RPMS" \
        "${tmp}/top/SOURCES" "${tmp}/top/SPECS" "${tmp}/top/SRPMS" || exit 1
    release_file="${stage}/avalonos.repo.release"
    test_file="${stage}/avalonos.repo.test"
    weak_file="${stage}/avalonos.repo.gpgcheck0"
    policy_file="${stage}/dnf-policy.v1"
    leak_file="${stage}/fixture.txt"
    testseed_file="${stage}/testseed-marker"
    write_bytes "$release_file" '[avalonos]' "baseurl=${release_url}" 'gpgcheck=1' 'repo_gpgcheck=1' "gpgkey=${prod_gpg}" 'sslverify=1'
    write_bytes "$test_file" '[avalonos]' "baseurl=${test_url}" 'gpgcheck=1' 'repo_gpgcheck=1' "gpgkey=${prod_gpg}" 'sslverify=1'
    write_bytes "$weak_file" '[avalonos]' "baseurl=${release_url}" 'gpgcheck=0' 'repo_gpgcheck=1' "gpgkey=${prod_gpg}" 'sslverify=1'
    write_bytes "$testseed_file" 'synthetic avalonos-testseed marker'
    write_bytes "$policy_file" 'avalonos.priority=99'
    write_bytes "$leak_file" '10.0.2.2'
    if ! grep -F -x -q -- "baseurl=${release_url}" "$release_file"; then
        die 'FAIL release fixture URL missing'
    fi
    if ! grep -F -x -q -- 'gpgcheck=1' "$release_file"; then
        die 'FAIL release fixture gpgcheck missing'
    fi
    if ! grep -F -x -q -- "gpgkey=${prod_gpg}" "$release_file"; then
        die 'FAIL release fixture gpgkey missing'
    fi
    if grep -F -q -- '10.0.2.2' "$release_file"; then
        die 'FAIL release fixture contains test endpoint'
    fi
    if ! grep -F -x -q -- "baseurl=${test_url}" "$test_file"; then
        die 'FAIL TEST fixture URL missing'
    fi
    if ! grep -F -x -q -- 'gpgcheck=0' "$weak_file"; then
        die 'FAIL gpgcheck=0 fixture missing'
    fi
    if grep -F -q -- 'http' "$policy_file" || grep -F -q -- 'baseurl' "$policy_file"; then
        die 'FAIL policy fixture contains a URL'
    fi
    if ! grep -F -x -q -- 'avalonos.priority=99' "$policy_file"; then
        die 'FAIL policy fixture priority missing'
    fi
    if ! grep -F -x -q -- '10.0.2.2' "$leak_file"; then
        die 'FAIL leak fixture string missing'
    fi
    build_one avalonos-integrity /usr/share/avalonos/dnf-policy.v1 "$policy_file" \
        "$release_repo" "$test_repo" "$http_repo" "$leak_repo" "$weak_repo" "$testseed_repo"
    build_one avalonos /etc/yum.repos.d/avalonos.repo "$release_file" \
        "$release_repo" "$test_repo" "$leak_repo" "$testseed_repo"
    build_one avalonos /etc/yum.repos.d/avalonos.repo "$test_file" \
        "$http_repo"
    build_one avalonos /etc/yum.repos.d/avalonos.repo "$weak_file" \
        "$weak_repo"
    build_one avalonos-extra /usr/share/avalonos/fixture.txt "$leak_file" \
        "$leak_repo"
    build_one avalonos-testseed /usr/libexec/avalonos/testseed-marker "$testseed_file" \
        "$testseed_repo"
    count_rpms "$release_repo" 2
    count_rpms "$test_repo" 2
    count_rpms "$leak_repo" 3
    count_rpms "$weak_repo" 2
    count_rpms "$testseed_repo" 3
    count_rpms "$empty_repo" 0
    assert_gate 'production set in release mode' zero "$release_repo"
    assert_gate 'production set in TEST mode' zero "$test_repo" --test-build
    assert_gate 'production set in release mode (TEST fixture)' zero "$test_repo"
    assert_gate 'production set in TEST mode (release fixture)' zero "$release_repo" --test-build
    assert_gate 'HTTP TEST set in release mode' failtext "$http_repo"
    assert_gate 'HTTP TEST set in TEST mode' failtext "$http_repo" --test-build
    assert_gate 'release set with 10.0.2.2 in another RPM' failtext "$leak_repo"
    assert_gate 'release set with gpgcheck=0' failtext "$weak_repo"
    assert_gate 'TEST mode with leaked endpoint' failtext "$leak_repo" --test-build
    assert_gate 'TEST mode with gpgcheck=0' failtext "$weak_repo" --test-build
    assert_gate 'avalonos-testseed in release mode' failtext "$testseed_repo"
    assert_gate 'avalonos-testseed with --test-build' zero "$testseed_repo" --test-build
    assert_gate 'empty repo is not a skip' nonzero "$empty_repo"
}

if (( $# == 0 )); then
    run_synthetic
    finish
elif [[ "$1" == '--real' ]]; then
    if (( $# != 3 )) || ! valid_repo_dir "$2" || ! valid_repo_dir "$3"; then
        usage
    fi
    four_assertions "$2" "$3"
    finish
else
    usage
fi
