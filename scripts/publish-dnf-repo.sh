#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: publish-dnf-repo.sh --output DIR --rpms DIR --releasever VER
       --pubkey PATH [--basearch ARCH] [--key-id ID] [--fingerprint FPR] [--dry-run]
Stages a local DNF repository; no network publication is performed.
USAGE
}

output="" rpms="" releasever="" basearch=x86_64 key_id="" pubkey="" fingerprint=F0AA82E5FEB779364658A18D96508B1357FDAB48 dry_run=0
while (($#)); do
  case "$1" in
    --output|--rpms|--releasever|--basearch|--key-id|--pubkey|--fingerprint)
      (($# >= 2)) || { usage; exit 2; }
      case "$1" in
        --output) output=$2 ;;
        --rpms) rpms=$2 ;;
        --releasever) releasever=$2 ;;
        --basearch) basearch=$2 ;;
        --key-id) key_id=$2 ;;
        --pubkey) pubkey=$2 ;;
        --fingerprint) fingerprint=$2 ;;
      esac
      shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    --help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done

[[ -n $output && -n $rpms && -n $releasever && -n $basearch && -n $pubkey ]] || { usage; exit 2; }
[[ $releasever =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ && $releasever != . && $releasever != .. && $basearch =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ && $basearch != . && $basearch != .. ]] || { printf 'Invalid release or architecture\n' >&2; exit 2; }
[[ -d $rpms && ! -L $rpms && -f $pubkey && ! -L $pubkey && -r $pubkey ]] || { printf 'RPM directory or readable non-symlink public key not found\n' >&2; exit 1; }
# L-1: do not follow a symlinked output directory (same policy as --pubkey).
if [[ -L $output ]]; then
  printf 'Output directory must not be a symlink\n' >&2; exit 1
fi
[[ $fingerprint =~ ^[[:xdigit:]]{40}$ ]] || { printf 'Invalid fingerprint\n' >&2; exit 1; }
fingerprint=$(printf '%s' "$fingerprint" | tr '[:lower:]' '[:upper:]')
if [[ -z $key_id && $dry_run -eq 0 ]]; then
  printf 'A key ID is required unless --dry-run is set\n' >&2
  exit 2
fi
command -v createrepo_c >/dev/null || { printf 'createrepo_c is required\n' >&2; exit 1; }
command -v gpg >/dev/null || { printf 'gpg is required to inspect the public key\n' >&2; exit 1; }
# Inspect and later copy the same local snapshot; never publish unchecked input.
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
chmod 700 "$tmp_dir"
cp "$pubkey" "$tmp_dir/public-key" || { printf 'Cannot read public key\n' >&2; exit 1; }
if ! LC_ALL=C awk '
  /PRIVATE|SECRET/ { bad=1 }
  /^-----BEGIN PGP PUBLIC KEY BLOCK-----\r?$/ { if (state != 0) bad=1; state=1; next }
  /^-----END PGP PUBLIC KEY BLOCK-----\r?$/ { if (state != 1) bad=1; state=2; next }
  state != 1 && $0 !~ /^[[:space:]]*$/ { bad=1 }
  END { if (bad || state != 2) exit 1 }
' "$tmp_dir/public-key"; then
  printf 'Public key armor is missing or contains private material\n' >&2; exit 1
fi
mkdir -m 700 "$tmp_dir/gnupg"
if ! GNUPGHOME="$tmp_dir/gnupg" gpg --batch --show-keys --with-colons "$tmp_dir/public-key" > "$tmp_dir/key-info" 2>/dev/null; then
  printf 'Cannot inspect public key\n' >&2; exit 1
fi
if ! awk -F: -v pin="$fingerprint" '
  $1 == "sec" || $1 == "ssb" { bad=1 }
  $1 == "pub" { pubs++; primary=1; next }
  $1 == "fpr" && primary { if (toupper($10) != pin) bad=1; found++; primary=0 }
  END { if (bad || pubs != 1 || found != 1) exit 1 }
' "$tmp_dir/key-info"; then
  printf 'Public key is secret, invalid, or does not match the fingerprint\n' >&2; exit 1
fi
shopt -s nullglob
rpm_files=("$rpms"/*.rpm)
((${#rpm_files[@]})) || { printf 'No RPM files found in %s\n' "$rpms" >&2; exit 1; }
# L-1: copy only regular RPM files; a symlink named *.rpm must not be staged.
for rpm in "${rpm_files[@]}"; do
  if [[ -L $rpm || ! -f $rpm ]]; then
    printf 'RPM must be a regular file, not a symlink: %s\n' "$rpm" >&2; exit 1
  fi
done
repo_dir=$output/repo/$releasever/$basearch
# Refuse to mix a new release with stale files or signatures.
if [[ -e $repo_dir ]]; then
  printf 'Repository destination already exists: %s\n' "$repo_dir" >&2
  exit 1
fi
# P-I13-011: build in a temp tree and move into place only after success,
# so a failed createrepo/gpg cannot leave a partial dest.
stage_repo=$tmp_dir/stage/repo/$releasever/$basearch
mkdir -p "$stage_repo"
cp "${rpm_files[@]}" "$stage_repo/"
createrepo_c "$stage_repo"
if [[ -n $key_id ]]; then
  gpg --batch --armor --detach-sign --local-user "$key_id" --output "$stage_repo/repodata/repomd.xml.asc" "$stage_repo/repodata/repomd.xml"
  # P-I13: non-dry runs must have the detached signature before the tree is moved into place.
  if [[ $dry_run -eq 0 && ! -s $stage_repo/repodata/repomd.xml.asc ]]; then
    printf 'Signing failed: missing repomd.xml.asc\n' >&2; exit 1
  fi
else
  printf 'Dry run: no key ID provided; metadata will not be signed.\n' >&2
fi
mkdir -p "$output/repo/$releasever"
mv "$stage_repo" "$repo_dir"
cp "$tmp_dir/public-key" "$output/$(basename "$pubkey")"
printf 'Staged DNF repository at %s\n' "$repo_dir"
