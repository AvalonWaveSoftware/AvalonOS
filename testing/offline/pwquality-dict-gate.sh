#!/usr/bin/env bash
# Offline gate: run alongside rpm-install-gate.sh and rpmlint-all-test.sh.
# Run as root in Fedora 44, with Fedora repositories and either a local
# firstboot RPM plus its AvalonOS sibling RPMs in configured repositories,
# or a local repository containing those RPMs (--repo).
set -euo pipefail

usage() {
    echo "Usage: $0 [--rpm /path/avalonos-firstboot.rpm | --repo /path/to/repo]" >&2
    exit 2
}
rpm_path=${AVALONOS_FIRSTBOOT_RPM:-}
repo_path=
while (($#)); do
    case "$1" in
        --rpm) (($# >= 2)) || usage; rpm_path=$2; shift 2 ;;
        --repo) (($# >= 2)) || usage; repo_path=$2; shift 2 ;;
        *) usage ;;
    esac
done
[[ -z $rpm_path || -z $repo_path ]] || usage
[[ -n $rpm_path || -n $repo_path ]] || usage
(( EUID == 0 )) || { echo 'Run as root in Fedora 44.' >&2; exit 1; }
[[ -r /etc/os-release ]] && . /etc/os-release
[[ ${ID:-} == fedora && ${VERSION_ID:-} == 44 ]] || {
    echo 'This gate requires Fedora 44.' >&2; exit 1;
}
if [[ -n $rpm_path ]]; then
    [[ -f $rpm_path ]] || { echo 'Firstboot RPM not found.' >&2; exit 1; }
    rpm_path=$(realpath "$rpm_path")
    [[ $(rpm -qp --qf '%{NAME}' "$rpm_path") == avalonos-firstboot ]] || {
        echo 'The RPM must be avalonos-firstboot.' >&2; exit 1;
    }
else
    [[ -d $repo_path/repodata ]] || { echo 'Local repository has no repodata.' >&2; exit 1; }
    repo_path=$(realpath "$repo_path")
fi

# Host temporary directories may not exist in an installroot's chroot.
unset TMPDIR TMP TEMP
work=$(mktemp -d /tmp/pwquality-dict-gate.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
negative=$work/negative
positive=$work/positive
mkdir -p "$negative" "$positive"
dnf_root() {
    local root=$1
    shift
    dnf --use-host-config --installroot="$root" --releasever=44 \
        --setopt=install_weak_deps=False \
        --setopt=fedora-cisco-openh264.enabled=0 -y "$@"
}

# Verify that the failure really is a missing dictionary, not a policy error.
dnf_root "$negative" install python3-pwquality
if rpm --root "$negative" -q cracklib-dicts >/dev/null 2>&1 ||
   [[ -e $negative/usr/share/cracklib/pw_dict.pwd || -e $negative/usr/share/cracklib/pw_dict.pwd.gz ]]; then
    echo 'Negative install unexpectedly contains the cracklib dictionary.' >&2; exit 1
fi
cat > "$work/check.py" <<'PY'
import sys
import pwquality

settings = pwquality.PWQSettings()
settings.read_config()
try:
    settings.check('QaGrubTest14xx', None, None)  # Invented test value.
except pwquality.PWQError as error:
    if sys.argv[1] == 'missing' and 'error loading dictionary' in str(error).lower():
        print('Expected dictionary-load failure observed')
        sys.exit(0)
    raise
if sys.argv[1] == 'missing':
    sys.exit('Expected a dictionary-load failure')
print('Dictionary check passed')
PY
mkdir -p "$negative/tmp"
cp "$work/check.py" "$negative/tmp/pwquality-check.py"
chroot "$negative" /usr/bin/python3 /tmp/pwquality-check.py missing

# DNF must resolve firstboot's actual hard Requires with weak dependencies off.
if [[ -n $repo_path ]]; then
    # Local unsigned build repo: check Fedora packages, not the unsigned RPMs.
    dnf_root "$positive" --repofrompath="avalonos-gate,file://$repo_path" \
        --setopt=avalonos-gate.gpgcheck=0 install avalonos-firstboot
else
    dnf_root "$positive" install "$rpm_path"
fi
rpm --root "$positive" -q avalonos-firstboot cracklib-dicts python3-pwquality
mkdir -p "$positive/tmp"
cp "$work/check.py" "$positive/tmp/pwquality-check.py"
chroot "$positive" /usr/bin/python3 /tmp/pwquality-check.py present
printf '%s\n' 'PASS: firstboot installs a working pwquality dictionary with weak dependencies disabled.'
