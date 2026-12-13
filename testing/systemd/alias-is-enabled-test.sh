#!/usr/bin/env bash
# Real-systemd check of the sc-helper alias parser fixtures (rootless Podman, no sudo).
# Optional: AOS_RPM_DIR=<dir with avalonos-rs RPM> also runs the real helper
# end to end against real systemd (set security, then off) inside the container.
# The container has no polkit agent, so that part supplies PKEXEC_UID for a
# wheel user and runs the helper as root, which is what pkexec does after authorization.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
image="localhost/avalonos-alias-test:1"
name="avalonos-alias-test-$$"
tmpdir=$(mktemp -d)
chmod 0700 "$tmpdir"
cleanup() { podman rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$tmpdir"; }
trap cleanup EXIT
base=registry.fedoraproject.org/fedora:44
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
fixture="$script_dir/../offline/fixtures/fedora44.digest"
if [ -f "$fixture" ]; then base="$base@$(cat "$fixture")"; fi
printf '%s\n' "FROM $base" \
  'RUN dnf -y -q install systemd dnf5-plugin-automatic && dnf clean all' \
  'CMD ["/sbin/init"]' > "$tmpdir/Containerfile"
podman build -q -t "$image" "$tmpdir" >/dev/null
podman run -d --name "$name" --systemd=always "$image" >/dev/null
for _ in $(seq 1 30); do
  state=$(podman exec "$name" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
case "$state" in running|degraded) ;; *) echo 'systemd did not become ready' >&2; exit 1 ;; esac
# Command substitution strips trailing newlines, so capture bytes in files and compare.
rc=0; podman exec "$name" systemctl is-enabled dnf5-automatic.timer > "$tmpdir/stock" || rc=$?
[ "$rc" -eq 1 ] || { echo "stock is-enabled rc=$rc" >&2; exit 1; }
printf 'disabled\n' | cmp -s - "$tmpdir/stock" || { echo 'stock is-enabled output differs from fixture' >&2; exit 1; }
rc=0; podman exec "$name" systemctl is-enabled dnf-automatic.timer > "$tmpdir/alias" || rc=$?
[ "$rc" -eq 0 ] || { echo "is-enabled rc=$rc" >&2; exit 1; }
printf 'alias\n' | cmp -s - "$tmpdir/alias" || { echo 'is-enabled output differs from fixture' >&2; exit 1; }
podman exec "$name" systemctl show -p Id --value dnf-automatic.timer > "$tmpdir/target"
printf 'dnf5-automatic.timer\n' | cmp -s - "$tmpdir/target" || { echo 'alias target differs from fixture' >&2; exit 1; }
printf '%s\n' 'Real systemd outputs match the sc-helper alias parser fixtures.'
if [ -n "${AOS_RPM_DIR:-}" ]; then
  podman cp "$AOS_RPM_DIR" "$name:/tmp/aosrpm"
  podman exec "$name" bash -c 'dnf -y -q install --nogpgcheck /tmp/aosrpm/avalonos-rs-[0-9]*.x86_64.rpm >/dev/null'
  # No polkit agent in this container. privileged_entry accepts PKEXEC_UID of a wheel user.
  cat > "$tmpdir/helper-set.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
mode=${1:-}
case "$mode" in
    security|off) ;;
    *) printf '%s\n' 'helper-set: mode must be security or off' >&2; exit 2 ;;
esac
if ! id aos-alias >/dev/null 2>&1; then
    useradd -M -G wheel -- aos-alias
fi
uid=$(id -u -- aos-alias)
printf '%s' "{\"mode\":\"${mode}\"}" | PKEXEC_UID="$uid" /usr/libexec/avalonos/sc-autoupdate autoupdate-set
EOF
  chmod 0755 "$tmpdir/helper-set.sh"
  podman cp "$tmpdir/helper-set.sh" "$name:/tmp/helper-set.sh"
  for mode in security off; do
    out=$(podman exec "$name" /tmp/helper-set.sh "$mode")
    printf '%s\n' "$out"
    printf '%s' "$out" | grep -q '"ok":true' || { echo "helper set $mode failed" >&2; exit 1; }
  done
  printf '%s\n' 'Real helper set security/off succeeded against real systemd.'
fi
