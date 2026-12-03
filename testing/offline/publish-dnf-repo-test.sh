#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
script=$root/scripts/publish-dnf-repo.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/rpms"
printf 'dummy rpm\n' > "$tmp/rpms/foo-1-1.x86_64.rpm"
printf 'scap fixture\n' > "$tmp/rpms/avalonos-scap-l2-0.1.0-1.noarch.rpm"
if grep -En '(^|[;&|[:space:]])(git|gh|ssh|curl|pages)([[:space:]]|$)' "$script"; then
  printf 'Unexpected publish command in script\n' >&2; exit 1
fi
if grep -En -- '--passphrase|passphrase-file' "$script"; then
  printf 'Unexpected passphrase option in script\n' >&2; exit 1
fi
if ! command -v gpg >/dev/null; then
  printf 'SKIP: gpg unavailable; key validation, layout, signing, and integration cases.\n'
  exit 0
fi
real_gpg=$(command -v gpg)
export GNUPGHOME=$tmp/gnupg
mkdir -m 700 "$GNUPGHOME"
cat > "$tmp/key-batch" <<'KEY'
Key-Type: RSA
Key-Length: 2048
Name-Real: Offline Test Only
Name-Email: offline-test@example.invalid
Expire-Date: 0
%no-protection
%commit
KEY
gpg --batch --generate-key "$tmp/key-batch" >/dev/null 2>&1
key_id=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" {print $10; exit}')
[[ -n $key_id ]]
gpg --batch --armor --export "$key_id" > "$tmp/RPM-GPG-KEY-avalonos"
gpg --batch --armor --export-secret-keys "$key_id" > "$tmp/private-key"
export REAL_GPG=$real_gpg
# The stub provides deterministic metadata for layout and argv checks, not a signature.
cat > "$tmp/bin/createrepo_c" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ $# == 1 ]]
printf '%s\n' "$1" > "$TEST_TMP/createrepo-arg"
mkdir -p "$1/repodata"
printf '<repomd/>\n' > "$1/repodata/repomd.xml"
STUB
chmod +x "$tmp/bin/createrepo_c"
export TEST_TMP=$tmp
export PATH="$tmp/bin:$PATH"
if "$script" --rpms "$tmp/rpms" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --dry-run >/dev/null 2>&1; then exit 1; fi
if "$script" --output "$tmp/missing" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --dry-run >/dev/null 2>&1; then exit 1; fi
if "$script" --output "$tmp/unsigned-refused" --rpms "$tmp/rpms" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" >/dev/null 2>&1; then exit 1; fi
"$script" --output "$tmp/out" --rpms "$tmp/rpms" --releasever 44 --basearch x86_64 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --dry-run 2>"$tmp/stderr"
repo=$tmp/out/repo/44/x86_64
# createrepo runs in a temp staging dir (P-I13) that is then moved into place.
[[ $(cat "$tmp/createrepo-arg") == */repo/44/x86_64 ]]
[[ $(cat "$tmp/createrepo-arg") != "$repo" ]]
[[ -f $repo/foo-1-1.x86_64.rpm && -f $repo/repodata/repomd.xml && ! -e $repo/repodata/repomd.xml.asc ]]
cmp "$tmp/rpms/avalonos-scap-l2-0.1.0-1.noarch.rpm" "$repo/avalonos-scap-l2-0.1.0-1.noarch.rpm"
[[ -f $tmp/rpms/foo-1-1.x86_64.rpm && -f $tmp/out/RPM-GPG-KEY-avalonos ]]
grep -q 'no key ID' "$tmp/stderr"
"$script" --output "$tmp/signed" --rpms "$tmp/rpms" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --key-id "$key_id" --dry-run
signed_repo=$tmp/signed/repo/44/x86_64
mkdir -m 700 "$tmp/verify"
GNUPGHOME=$tmp/verify gpg --batch --import "$tmp/RPM-GPG-KEY-avalonos" >/dev/null 2>&1
GNUPGHOME=$tmp/verify gpg --batch --verify "$signed_repo/repodata/repomd.xml.asc" "$signed_repo/repodata/repomd.xml"
cmp "$tmp/RPM-GPG-KEY-avalonos" "$tmp/signed/RPM-GPG-KEY-avalonos"
# Reject malformed, secret, symlinked, and unpinned input before staging.
ln -s "$tmp/RPM-GPG-KEY-avalonos" "$tmp/link-key"
printf 'not a key\n' > "$tmp/plain-key"
printf '\000\001\002' > "$tmp/binary-key"
for bad_key in "$tmp/link-key" "$tmp/private-key" "$tmp/plain-key" "$tmp/binary-key"; do
  if "$script" --output "$tmp/rejected" --rpms "$tmp/rpms" --releasever 44 --pubkey "$bad_key" --fingerprint "$key_id" --dry-run >/dev/null 2>&1; then
    printf 'Unexpected acceptance of %s\n' "$bad_key" >&2; exit 1
  fi
  [[ ! -e $tmp/rejected ]]
done
if "$script" --output "$tmp/rejected" --rpms "$tmp/rpms" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint 0000000000000000000000000000000000000000 --dry-run >/dev/null 2>&1; then exit 1; fi
# Secret packets disguised with public armor must also be refused.
sed 's/PGP PRIVATE KEY BLOCK/PGP PUBLIC KEY BLOCK/g' "$tmp/private-key" > "$tmp/disguised-key"
if "$script" --output "$tmp/rejected" --rpms "$tmp/rpms" --releasever 44 --pubkey "$tmp/disguised-key" --fingerprint "$key_id" --dry-run >/dev/null 2>&1; then exit 1; fi
# Exercise the explicit secret-record guard even if GPG refuses disguised armor.
cat > "$tmp/bin/gpg" <<'STUB'
#!/usr/bin/env bash
"$REAL_GPG" "$@" || exit $?
printf 'sec:::::::::\n'
STUB
chmod +x "$tmp/bin/gpg"
if "$script" --output "$tmp/rejected" --rpms "$tmp/rpms" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --dry-run >/dev/null 2>&1; then exit 1; fi
rm "$tmp/bin/gpg"
# Capture signing argv without claiming that a signature was produced.
cat > "$tmp/bin/gpg" <<'STUB'
#!/usr/bin/env bash
if [[ $* == *--show-keys* ]]; then
  exec "$REAL_GPG" "$@"
fi
printf '%s\n' "$@" > "$TEST_TMP/gpg-args"
STUB
chmod +x "$tmp/bin/gpg"
"$script" --output "$tmp/argv" --rpms "$tmp/rpms" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --key-id test-key-id --dry-run
# Signing is also in the staging dir; require the safe argv shape, not a fixed dest path.
grep -q -- '--batch' "$tmp/gpg-args"
grep -q -- '--armor' "$tmp/gpg-args"
grep -q -- '--detach-sign' "$tmp/gpg-args"
grep -q -- '--local-user test-key-id' "$tmp/gpg-args" || grep -q -- $'--local-user\ntest-key-id' "$tmp/gpg-args"
if grep -E -q -- '--passphrase|passphrase-file' "$tmp/gpg-args"; then
  printf 'Passphrase option in captured gpg argv\n' >&2; exit 1
fi
grep -q 'repomd.xml.asc' "$tmp/gpg-args"
grep -q 'repomd.xml' "$tmp/gpg-args"
rm "$tmp/bin/gpg"
# Ignore $tmp/bin stubs when looking up host tools. PATH#*: was too
# brittle and made this case skip even when rpmbuild was present.
host_path() {
  local cmd="$1" p
  local IFS=:
  for p in $PATH; do
    [[ $p == "$tmp/bin" ]] && continue
    if [[ -x $p/$cmd ]]; then
      printf '%s\n' "$p/$cmd"
      return 0
    fi
  done
  return 1
}
real_rpmbuild=$(host_path rpmbuild || true)
real_createrepo=$(host_path createrepo_c || true)
if [[ -n $real_rpmbuild ]]; then
  mkdir -p "$tmp/build/BUILD" "$tmp/build/RPMS" "$tmp/build/SOURCES" "$tmp/build/SPECS" "$tmp/build/SRPMS"
  cat > "$tmp/build/SPECS/test.spec" <<'SPEC'
Name: offline-repo-test
Version: 1
Release: 1
Summary: Offline repository test fixture
License: MIT
BuildArch: noarch
%description
Offline repository test fixture.
%install
mkdir -p %{buildroot}/usr/share/offline-repo-test
printf 'fixture\n' > %{buildroot}/usr/share/offline-repo-test/fixture
%files
/usr/share/offline-repo-test/fixture
SPEC
  "$real_rpmbuild" --define "_topdir $tmp/build" -bb "$tmp/build/SPECS/test.spec" >/dev/null
  [[ -n $(find "$tmp/build/RPMS" -name '*.rpm' -print -quit) ]]
  if [[ -n $real_createrepo ]]; then
    rm -f "$tmp/bin/createrepo_c"
    "$script" --output "$tmp/real" --rpms "$tmp/build/RPMS/noarch" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --dry-run
    [[ -s $tmp/real/repo/44/x86_64/repodata/repomd.xml ]]
  else
    printf 'SKIP: createrepo_c not on host PATH; rpmbuild fixture ran.\n'
  fi
else
  printf 'SKIP: real createrepo_c integration requires createrepo_c and rpmbuild.\n'
fi
# L-1: reject a symlinked --output dir, a symlinked --rpms dir, and a
# symlinked RPM among the inputs. No dest should be created.
mkdir -p "$tmp/real-out"
ln -s "$tmp/real-out" "$tmp/link-out"
if "$script" --output "$tmp/link-out" --rpms "$tmp/rpms" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --dry-run >/dev/null 2>&1; then
  printf 'Unexpected acceptance of a symlinked --output dir\n' >&2; exit 1
fi
[[ ! -e $tmp/real-out/repo ]]
ln -s "$tmp/rpms" "$tmp/link-rpms"
if "$script" --output "$tmp/rejected-link-rpms" --rpms "$tmp/link-rpms" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --dry-run >/dev/null 2>&1; then
  printf 'Unexpected acceptance of a symlinked --rpms dir\n' >&2; exit 1
fi
[[ ! -e $tmp/rejected-link-rpms ]]
mkdir -p "$tmp/rpms-with-link"
printf 'dummy rpm\n' > "$tmp/rpms-with-link/ok-1-1.x86_64.rpm"
ln -s "$tmp/rpms/foo-1-1.x86_64.rpm" "$tmp/rpms-with-link/evil-1-1.x86_64.rpm"
if "$script" --output "$tmp/rejected-link-rpm" --rpms "$tmp/rpms-with-link" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --dry-run >/dev/null 2>&1; then
  printf 'Unexpected acceptance of a symlinked RPM\n' >&2; exit 1
fi
[[ ! -e $tmp/rejected-link-rpm ]]
# P-I13: a failing createrepo must not leave a partial destination.
cat > "$tmp/bin/createrepo_c" <<'STUB'
#!/usr/bin/env bash
exit 1
STUB
chmod +x "$tmp/bin/createrepo_c"
if "$script" --output "$tmp/partial" --rpms "$tmp/rpms" --releasever 44 --pubkey "$tmp/RPM-GPG-KEY-avalonos" --fingerprint "$key_id" --dry-run >/dev/null 2>&1; then
  printf 'Unexpected success when createrepo_c fails\n' >&2; exit 1
fi
[[ ! -e $tmp/partial/repo ]]
printf 'Offline staging checks passed.\n'
