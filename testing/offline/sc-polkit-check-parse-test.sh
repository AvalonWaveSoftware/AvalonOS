#!/usr/bin/env bash
set -eu
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/../vm/sc-polkit-check.sh"
expected=/usr/libexec/avalonos/software-center-helper
for sample in \
  "  annotation:     org.freedesktop.policykit.exec.path -> $expected" \
  "  org.freedesktop.policykit.exec.path: $expected"; do
  actual=$(printf '%s\n' "$sample" | parse_exec_path)
  if [[ $actual != "$expected" ]]; then
    printf 'FAIL: expected %s, got %s\n' "$expected" "$actual" >&2
    exit 1
  fi
done
printf 'PASS: exec.path annotation formats\n'
