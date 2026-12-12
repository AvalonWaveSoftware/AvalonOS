#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}
read_nvr() {
  awk '
    /^Version:[[:space:]]*/ { v=$2; vc++ }
    /^Release:[[:space:]]*/ { r=$2; rc++ }
    END {
      sub(/%\{\?dist\}$/, "", r)
      if (vc != 1 || rc != 1 || v !~ /^[0-9A-Za-z._+~]+$/ || r !~ /^[0-9A-Za-z._+~]+$/) exit 1
      print v "-" r
    }
  ' "$1"
}
changed_without_bump() {
  [[ $1 != "$2" && $3 == "$4" ]]
}
if [[ ${1:-} == --self-test ]]; then
  if ! changed_without_bump old new 0.1.0-1 0.1.0-1; then
    printf 'FAIL: changed digest with unchanged NVR was accepted\n' >&2; exit 1
  fi
  if changed_without_bump old new 0.1.0-1 0.1.0-2 || changed_without_bump old old 0.1.0-1 0.1.0-1; then
    printf 'FAIL: valid fixture was rejected\n' >&2; exit 1
  fi
  printf 'NVR guard self-check passed.\n'; exit 0
fi
[[ $# == 0 ]] || { printf 'Usage: %s [--self-test]\n' "$0" >&2; exit 2; }
lock=$root/packaging/rpm/scap-l2.lock
pin=$root/packaging/rpm/scap-l2.sha256
spec=$root/packaging/rpm/avalonos-scap-l2.spec
[[ -f $lock && -f $pin && -f $spec ]] || { printf 'FAIL: SCAP lock, pin, or spec missing\n' >&2; exit 1; }
lock_digest=$(awk '$1 == "sha256" && NF == 2 {print $2}' "$lock")
lock_nvr=$(awk '$1 == "nvr" && NF == 2 {print $2}' "$lock")
[[ $lock_digest =~ ^[0-9a-f]{64}$ && $lock_nvr =~ ^[0-9A-Za-z._+~]+-[0-9A-Za-z._+~]+$ ]] || { printf 'FAIL: invalid SCAP lock\n' >&2; exit 1; }
digest=$(hash_file "$pin")
nvr=$(read_nvr "$spec") || { printf 'FAIL: cannot parse spec NVR\n' >&2; exit 1; }
[[ $digest == "$lock_digest" ]] || { printf 'FAIL: SCAP pin digest differs from lock; bump NVR and update lock\n' >&2; exit 1; }
[[ $nvr == "$lock_nvr" ]] || { printf 'FAIL: SCAP spec NVR differs from lock\n' >&2; exit 1; }
# Compare with the parent when both tracked inputs are available there.
if command -v git >/dev/null 2>&1 && git -C "$root" rev-parse --verify 'HEAD^' >/dev/null 2>&1; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  old_digest=
  if git -C "$root" show 'HEAD^:packaging/rpm/scap-l2.sha256' > "$tmp/pin" 2>/dev/null; then
    old_digest=$(hash_file "$tmp/pin")
  elif git -C "$root" show 'HEAD^:packaging/rpm/scap-l2.lock' > "$tmp/lock" 2>/dev/null; then
    old_digest=$(awk '$1 == "sha256" && NF == 2 {print $2}' "$tmp/lock")
    [[ $old_digest =~ ^[0-9a-f]{64}$ ]] || { printf 'FAIL: invalid parent SCAP lock\n' >&2; exit 1; }
  fi
  if [[ -n $old_digest ]] && git -C "$root" show 'HEAD^:packaging/rpm/avalonos-scap-l2.spec' > "$tmp/spec" 2>/dev/null; then
    old_nvr=$(read_nvr "$tmp/spec") || { printf 'FAIL: cannot parse parent spec NVR\n' >&2; exit 1; }
    if changed_without_bump "$old_digest" "$digest" "$old_nvr" "$nvr"; then
      printf 'FAIL: SCAP content changed without an NVR bump from parent\n' >&2; exit 1
    fi
  fi
fi
printf 'SCAP content NVR checks passed.\n'
