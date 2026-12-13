#!/usr/bin/env bash
# Inspect built RPM payloads and scriptlets, or exercise the tree checks.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin LC_ALL=C

usage() { printf '%s\n' 'usage: release-repo-url-gate.sh REPO [--test-build] | --self-test' >&2; exit 2; }
fail=0
repo_count=0
policy_count=0
repo_url=
policy_url=
mode=release
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }

# A single explicit value is required; duplicate keys and additional sections
# cannot silently override the settings DNF will consume.
repo_values() {
    awk '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    /^[[:space:]]*([#;]|$)/ { next }
    { line=trim($0)
      if (line ~ /^\[/) { if (line != "[avalonos]" || section++) exit 1; next }
      p=index(line,"="); if (!p || !section) exit 1
      k=trim(substr(line,1,p-1)); v=trim(substr(line,p+1))
      if (k == "baseurl" || k == "gpgcheck" || k == "repo_gpgcheck" || k == "sslverify") {
          if (seen[k]++) exit 1; val[k]=v
      }
    }
    END { if (section != 1 || seen["baseurl"] != 1 || val["gpgcheck"] != "1" || val["repo_gpgcheck"] != "1" || val["sslverify"] != "1") exit 1
          print val["baseurl"] }
    ' < "$1"
}
policy_value() {
    awk '
    /^[[:space:]]*([#;]|$)/ { next }
    { line=$0; sub(/^[[:space:]]+/, "", line)
      if (line ~ /^avalonos\.baseurl[[:space:]]*=/) {
          sub(/^[^=]*=[[:space:]]*/, "", line); sub(/[[:space:]]+$/, "", line)
          if (++n != 1) exit 1; value=line
      }
    }
    END { if (n > 1) exit 1; print value }
    ' < "$1"
}
valid_url() {
    local url=$1 prefix
    if [[ $mode == release ]]; then prefix='https://avalonwavesoftware.github.io/AvalonOS/repo/'
    else prefix='http://10.0.2.2:18080/repo/'; fi
    [[ $url == "$prefix"* && $url =~ ^[A-Za-z0-9_./:\$-]+$ ]]
}
# Called once per extracted payload. Global counts enforce exactly one of each
# required file across the complete RPM set.
check_tree() {
    local tree=$1 rc=0 value file
    if [[ $mode == release ]]; then
        grep -arEl '10\.0\.2\.2|127\.0\.0\.1:18080' "$tree" >/dev/null 2>&1 || rc=$?
        if (( rc == 1 )); then ok 'payload has no test endpoints'
        else bad 'payload contains test endpoints or could not be scanned'; fi
    fi
    file=$tree/etc/yum.repos.d/avalonos.repo
    if [[ -e $file || -L $file ]]; then
        ((repo_count+=1))
        if [[ -f $file && ! -L $file ]] && value=$(repo_values "$file") && valid_url "$value"; then
            repo_url=$value; ok 'avalonos repo URL and signature/TLS settings'
        else bad 'avalonos repo URL and signature/TLS settings'; fi
    fi
    file=$tree/usr/share/avalonos/dnf-policy.v1
    if [[ -e $file || -L $file ]]; then
        ((policy_count+=1))
        # dnf-policy.v1 carries no URL by design (priority/cost/skip only);
        # a URL, if one is ever added, must be valid and match the repo file.
        if [[ -f $file && ! -L $file ]] && value=$(policy_value "$file") && { [[ -z $value ]] || valid_url "$value"; }; then
            policy_url=$value; ok 'avalonos policy URL absent or valid'
        else bad 'avalonos policy URL absent or valid'; fi
    fi
}
finish_trees() {
    if (( repo_count == 1 && policy_count == 1 )) && [[ -n $repo_url ]] && [[ -z $policy_url || $repo_url == "$policy_url" ]]; then
        ok 'one repo and one policy with matching URLs'
    else bad 'one repo and one policy with matching URLs'; fi
}

if [[ ${1-} == --self-test ]]; then
    (( $# == 1 )) || usage
    tmp=$(mktemp -d) || exit 1
    trap '/bin/rm -rf -- "$tmp"' EXIT
    for kind in release test; do
        /bin/mkdir -p "$tmp/$kind/etc/yum.repos.d" "$tmp/$kind/usr/share/avalonos"
        mode=$kind
        if [[ $kind == release ]]; then url='https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/'
        else url='http://10.0.2.2:18080/repo/$releasever/$basearch/'; fi
        printf '[avalonos]\nbaseurl=%s\ngpgcheck=1\nrepo_gpgcheck=1\nsslverify=1\n' "$url" > "$tmp/$kind/etc/yum.repos.d/avalonos.repo"
        printf 'avalonos.baseurl=%s\n' "$url" > "$tmp/$kind/usr/share/avalonos/dnf-policy.v1"
        fail=0; repo_count=0; policy_count=0; repo_url=; policy_url=
        check_tree "$tmp/$kind"; finish_trees
        (( fail == 0 )) || exit 1
    done
    # Negative controls cover a leaked endpoint, a missing policy URL, a
    # mismatched URL, and duplicate or weakened repo settings.
    mode=release
    printf '%s\n' '127.0.0.1:18080' > "$tmp/release/leak"
    fail=0; check_tree "$tmp/release" > /dev/null; (( fail != 0 )) || exit 1
    /bin/rm -- "$tmp/release/leak"
    printf '%s\n' 'avalonos.priority=99' > "$tmp/release/usr/share/avalonos/dnf-policy.v1"
    fail=0; check_tree "$tmp/release" > /dev/null; (( fail == 0 )) || exit 1
    printf '%s\n' 'avalonos.baseurl=http://avalonwavesoftware.github.io/AvalonOS/repo/' > "$tmp/release/usr/share/avalonos/dnf-policy.v1"
    fail=0; check_tree "$tmp/release" > /dev/null; (( fail != 0 )) || exit 1
    printf '%s\n' 'avalonos.baseurl=https://avalonwavesoftware.github.io/AvalonOS/repo/other/' > "$tmp/release/usr/share/avalonos/dnf-policy.v1"
    fail=0; repo_count=0; policy_count=0; repo_url=; policy_url=
    { check_tree "$tmp/release"; finish_trees; } > /dev/null; (( fail != 0 )) || exit 1
    printf '%s\n' 'gpgcheck=0' >> "$tmp/release/etc/yum.repos.d/avalonos.repo"
    fail=0; check_tree "$tmp/release" > /dev/null; (( fail != 0 )) || exit 1
    ok 'self-test positive and negative controls'; exit 0
fi
(( $# >= 1 && $# <= 2 )) || usage
repo=$1
[[ -d $repo ]] || usage
if (( $# == 2 )); then [[ $2 == --test-build ]] || usage; mode=test; fi
repo=$(cd -- "$repo" && pwd -P) || exit 1
tmp=$(mktemp -d) || exit 1
trap '/bin/rm -rf -- "$tmp"' EXIT
if ! find "$repo" -type f -name '*.rpm' -print0 > "$tmp/rpms"; then
    bad 'RPM enumeration'; exit 1
fi
rpms=()
while IFS= read -r -d '' rpmfile; do rpms+=("$rpmfile"); done < "$tmp/rpms"
if (( ${#rpms[@]} == 0 )); then printf '%s\n' 'no RPMs found'; exit 77; fi
for rpmfile in "${rpms[@]}"; do
    name=
    if name=$(rpm -qp --nosignature --qf '%{NAME}' -- "$rpmfile") && [[ $name =~ ^[A-Za-z0-9+_.-]+$ ]]; then
        if [[ $mode == release && $name == avalonos-testseed ]]; then bad 'release excludes avalonos-testseed'
        else ok 'RPM name allowed'; fi
    else bad 'RPM name query'; fi
    if rpm -qp --nosignature --scripts -- "$rpmfile" > "$tmp/scripts"; then
        rc=0
        if [[ $mode == release ]]; then
            grep -aEq '10\.0\.2\.2|127\.0\.0\.1:18080' "$tmp/scripts" || rc=$?
            if (( rc == 1 )); then ok 'scriptlets have no test endpoints'; else bad 'scriptlets contain test endpoints or could not be scanned'; fi
        else ok 'scriptlets readable'; fi
    else bad 'scriptlets readable'; fi
    /bin/mkdir "$tmp/tree"
    if rpm2cpio "$rpmfile" > "$tmp/payload.cpio" && (cd "$tmp/tree" && cpio -id --quiet --no-absolute-filenames < "$tmp/payload.cpio"); then
        ok 'RPM payload extracted'; check_tree "$tmp/tree"
    else bad 'RPM payload extracted'; fi
    /bin/rm -rf -- "$tmp/tree" "$tmp/payload.cpio"
done
finish_trees
exit "$fail"
