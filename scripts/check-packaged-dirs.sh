#!/usr/bin/env bash
# P-I12: directories that appear in an AvalonOS RPM payload (or will, from
# the overlay + %install) must be owned by the package (%dir or a
# trailing-slash recursive %files entry). check-iso-unowned.sh looks at
# ISO slack, not RPM directory ownership, so this check is the one that
# catches cases like niri.service.wants.
#
#   check-packaged-dirs.sh --tree [ROOT]
#   check-packaged-dirs.sh --rpm  RPM [RPM...]
#   check-packaged-dirs.sh --iso-repo DIR   (all avalonos*.rpm in DIR)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
usage() { echo "usage: $0 --tree [ROOT] | --rpm RPM... | --iso-repo DIR" >&2; exit 2; }

# Directories the base OS (Fedora) is expected to own. Anything we create
# under these still has to be declared in %files.
os_owned() {
    case "$1" in
        /|/usr|/usr/bin|/usr/sbin|/usr/lib|/usr/lib64|/usr/libexec|/usr/share|/usr/include|/usr/src)
            return 0 ;;
        /usr/lib/systemd|/usr/lib/systemd/system|/usr/lib/systemd/user|/usr/lib/systemd/system-preset|/usr/lib/udev|/usr/lib/udev/rules.d)
            return 0 ;;
        /usr/lib/environment.d|/usr/lib/NetworkManager|/usr/lib/NetworkManager/conf.d|/usr/lib/sysctl.d|/usr/lib/tmpfiles.d)
            return 0 ;;
        /etc|/etc/pki|/etc/pki/rpm-gpg|/etc/yum.repos.d|/etc/xdg|/etc/systemd|/etc/systemd/system|/etc/systemd/user)
            return 0 ;;
        /etc/profile.d|/etc/skel|/etc/greetd|/etc/pam.d|/etc/dnf|/etc/dnf/automatic.conf.d)
            return 0 ;;
        /etc/modprobe.d|/etc/sysctl.d|/etc/sudoers.d|/etc/cron.d|/etc/security|/etc/security/limits.d|/etc/security/pwquality.conf.d)
            return 0 ;;
        /etc/audit|/etc/audit/rules.d|/etc/aide.conf.d|/etc/systemd/coredump.conf.d|/etc/systemd/journald.conf.d)
            return 0 ;;
        /etc/containers|/etc/containers/storage.conf.d|/etc/crypto-policies|/etc/crypto-policies/policies|/etc/crypto-policies/policies/modules)
            return 0 ;;
        # filesystem owns /run and /var/log; packages may %ghost paths under
        # them (with a tmpfiles.d snippet) but must not claim the parents.
        /var|/var/cache|/var/cache/akmods|/var/log|/run)
            return 0 ;;
        /usr/share/wayland-sessions|/usr/share/color-schemes|/usr/share/qt6ct|/usr/share/qt6ct/colors)
            return 0 ;;
        /usr/share/rofi|/usr/share/rofi/themes|/usr/share/nvim|/usr/share/nvim/site/plugin|/usr/share/licenses|/usr/share/doc|/usr/share/xml|/usr/share/xml/scap|/usr/share/xml/scap/ssg)
            return 0 ;;
        # filesystem owns applications/; polkit (required by
        # avalonos-update-center) owns polkit-1/rules.d and polkit-1/actions (0.3.2 Email Alerts).
        /usr/share/applications|/usr/share/polkit-1|/usr/share/polkit-1/rules.d|/usr/share/polkit-1/actions|/usr/share/dnf5|/usr/share/dnf5/libdnf.conf.d|/usr/share/dnf5/dnf5-plugins|/usr/share/dnf5/dnf5-plugins/automatic.conf.d)
            return 0 ;;
        *)
            return 1 ;;
    esac
}

parents_of() {
    local p="$1"
    p="${p%/}"
    while [ -n "$p" ] && [ "$p" != / ]; do
        p="$(dirname "$p")"
        [ "$p" = / ] && break
        printf '%s\n' "$p"
    done
}

# Expand a handful of RPM macros used in avalonos.spec %files.
expand_macros() {
    local s="$1"
    s="${s//%\{_sysconfdir\}/\/etc}"
    s="${s//%\{_prefix\}/\/usr}"
    s="${s//%\{_bindir\}/\/usr\/bin}"
    s="${s//%\{_libexecdir\}/\/usr\/libexec}"
    s="${s//%\{_datadir\}/\/usr\/share}"
    s="${s//%\{_userunitdir\}/\/usr\/lib\/systemd\/user}"
    s="${s//%\{_unitdir\}/\/usr\/lib\/systemd\/system}"
    s="${s//%\{_presetdir\}/\/usr\/lib\/systemd\/system-preset}"
    s="${s//%\{_udevrulesdir\}/\/usr\/lib\/udev\/rules.d}"
    s="${s//%\{_sysctldir\}/\/usr\/lib\/sysctl.d}"
    s="${s//%\{_docdir\}/\/usr\/share\/doc}"
    s="${s//%\{name\}/avalonos}"
    # leftover %{foo} is left as-is; callers skip those lines
    printf '%s\n' "$s"
}

check_rpm() {
    local rpm="$1" fail=0 path mode name
    local -a owned=()
    local -a files=()
    if ! command -v rpm >/dev/null 2>&1; then
        echo "check-packaged-dirs: SKIP $rpm (rpm not installed)" >&2
        return 0
    fi
    name="$(rpm -qp --nosignature --qf '%{NAME}' "$rpm" 2>/dev/null || true)"
    case "$name" in
        avalonos*) ;;
        *) echo "check-packaged-dirs: SKIP $rpm (not an avalonos package)"; return 0 ;;
    esac
    while IFS=$'\t' read -r mode path; do
        [ -n "$path" ] || continue
        files+=("$path")
        case "$mode" in
            4*|d*) owned+=("$path") ;;
        esac
    done < <(rpm -qp --nosignature --qf '[%{FILEMODES:octal}\t%{FILENAMES}\n]' "$rpm" 2>/dev/null)

    # Also treat a trailing-slash name in the file list as a directory.
    for path in "${files[@]}"; do
        case "$path" in
            */) owned+=("${path%/}") ;;
        esac
    done

    for path in "${owned[@]}"; do
        if os_owned "$path"; then
            echo "check-packaged-dirs: FAIL $name owns Fedora-owned directory $path ($rpm)" >&2
            fail=1
        fi
    done

    for path in "${files[@]}"; do
        path="${path%/}"
        local p="$path"
        while true; do
            p="$(dirname "$p")"
            [ "$p" = / ] && break
            if os_owned "$p"; then
                break
            fi
            local found=0 dir
            for dir in "${owned[@]}"; do
                if [ "$dir" = "$p" ]; then found=1; break; fi
            done
            if [ "$found" -eq 0 ]; then
                echo "check-packaged-dirs: FAIL $rpm does not own directory $p (needed for $path)" >&2
                fail=1
                break
            fi
        done
    done
    if [ "$fail" -eq 0 ]; then
        echo "check-packaged-dirs: ok   $rpm"
    fi
    return "$fail"
}

check_iso_repo() {
    local dir="$1" rpm fail=0 found=0
    [ -d "$dir" ] || { echo "check-packaged-dirs: FAIL not a directory: $dir" >&2; return 1; }
    shopt -s nullglob
    for rpm in "$dir"/avalonos*.rpm "$dir"/*/avalonos*.rpm "$dir"/*/*/avalonos*.rpm; do
        [ -f "$rpm" ] || continue
        found=1
        check_rpm "$rpm" || fail=1
    done
    if [ "$found" -eq 0 ]; then
        echo "check-packaged-dirs: SKIP no avalonos RPMs in $dir"
        return 0
    fi
    return "$fail"
}

# --tree: parse avalonos.spec %files + overlay + generated install paths.
check_tree() {
    local root="$1"
    local spec="$root/packaging/rpm/avalonos.spec"
    local overlay="$root/overlay"
    [ -f "$spec" ] || { echo "check-packaged-dirs: FAIL no spec at $spec" >&2; return 1; }
    [ -d "$overlay" ] || { echo "check-packaged-dirs: FAIL no overlay at $overlay" >&2; return 1; }

    python3 - "$root" "$spec" "$overlay" <<'PY'
import os, sys, fnmatch
from pathlib import Path

root, spec_path, overlay = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
MACROS = {
    "%{_sysconfdir}": "/etc",
    "%{_prefix}": "/usr",
    "%{_bindir}": "/usr/bin",
    "%{_libexecdir}": "/usr/libexec",
    "%{_libdir}": "/usr/lib64",
    "%{_tmpfilesdir}": "/usr/lib/tmpfiles.d",
    "%{_localstatedir}": "/var",
    "%{_datadir}": "/usr/share",
    "%{_userunitdir}": "/usr/lib/systemd/user",
    "%{_unitdir}": "/usr/lib/systemd/system",
    "%{_presetdir}": "/usr/lib/systemd/system-preset",
    "%{_udevrulesdir}": "/usr/lib/udev/rules.d",
    "%{_sysctldir}": "/usr/lib/sysctl.d",
    "%{_docdir}": "/usr/share/doc",
    "%{name}": "avalonos",
}

OS_OWNED = {
    "/", "/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec",
    "/usr/share", "/usr/include", "/usr/src",
    "/usr/lib/systemd", "/usr/lib/systemd/system", "/usr/lib/systemd/user",
    "/usr/lib/systemd/system-preset",
    "/usr/lib/udev", "/usr/lib/udev/rules.d",
    "/usr/lib/environment.d", "/usr/lib/NetworkManager", "/usr/lib/NetworkManager/conf.d",
    "/usr/lib/sysctl.d", "/usr/lib/tmpfiles.d",
    "/etc", "/etc/pki", "/etc/pki/rpm-gpg", "/etc/yum.repos.d", "/etc/xdg",
    "/etc/systemd", "/etc/systemd/system", "/etc/systemd/user",
    "/etc/profile.d", "/etc/skel", "/etc/greetd", "/etc/pam.d", "/etc/dnf", "/etc/dnf/automatic.conf.d",
    "/etc/modprobe.d", "/etc/sysctl.d", "/etc/sudoers.d", "/etc/cron.d",
    "/etc/security", "/etc/security/limits.d", "/etc/security/pwquality.conf.d",
    "/etc/audit", "/etc/audit/rules.d", "/etc/aide.conf.d",
    "/etc/systemd/coredump.conf.d", "/etc/systemd/journald.conf.d",
    "/etc/containers", "/etc/containers/storage.conf.d",
    "/etc/crypto-policies", "/etc/crypto-policies/policies",
    "/etc/crypto-policies/policies/modules",
    "/var", "/var/cache", "/var/cache/akmods", "/var/log", "/run",
    "/usr/share/wayland-sessions", "/usr/share/color-schemes",
    "/usr/share/qt6ct", "/usr/share/qt6ct/colors",
    "/usr/share/rofi", "/usr/share/rofi/themes",
    "/usr/share/nvim", "/usr/share/nvim/site/plugin", "/usr/share/licenses", "/usr/share/doc",
    "/usr/share/xml", "/usr/share/xml/scap", "/usr/share/xml/scap/ssg",
    "/usr/share/applications", "/usr/share/polkit-1", "/usr/share/polkit-1/rules.d", "/usr/share/polkit-1/actions",
    "/usr/share/dnf5", "/usr/share/dnf5/libdnf.conf.d", "/usr/share/dnf5/dnf5-plugins", "/usr/share/dnf5/dnf5-plugins/automatic.conf.d",
}

def expand(s: str) -> str:
    for k, v in MACROS.items():
        s = s.replace(k, v)
    return s

def os_owned(p: str) -> bool:
    return p in OS_OWNED

# Parse every spec, retaining package identity for ownership diagnostics.
sections = []
for spec in sorted(spec_path.parent.glob("*.spec")):
    text = spec.read_text()
    name_line = next((line for line in text.splitlines() if line.startswith("Name:")), "")
    base_name = name_line.partition(":")[2].strip() or spec.stem
    local_macros = dict(MACROS)
    for raw in text.splitlines():
        parts = raw.strip().split(None, 2)
        if len(parts) == 3 and parts[0] in ("%global", "%define"):
            value = parts[2]
            for k, v in local_macros.items():
                value = value.replace(k, v)
            local_macros["%{" + parts[1] + "}"] = value
    cur = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("%files") and (len(line) == 6 or line[6].isspace()):
            args = line.split()[1:]
            package = base_name
            if args:
                package = args[1] if args[0] == "-n" and len(args) > 1 else base_name + "-" + args[0]
            cur = (package, local_macros, [])
            sections.append(cur)
            continue
        if line.startswith(("%changelog", "%package", "%post", "%pre", "%description", "%install", "%prep", "%build", "%check")):
            cur = None
            continue
        if cur is None or not line or line.startswith(("#", "%if", "%else", "%endif")):
            continue
        cur[2].append(line)

owned_dirs = set()
recursive_dirs = set()
payload_files = []  # absolute packaged file/dir paths (globs expanded)

def mark_dir(p: str, recursive: bool = False):
    p = p.rstrip("/") or p
    owned_dirs.add(p)
    if recursive:
        recursive_dirs.add(p)

def overlay_abs(rel: str) -> Path:
    # rel is like /usr/bin/foo -> overlay/usr/bin/foo
    return overlay / rel.lstrip("/")

def expand_glob(path: str):
    """Expand a %files glob against the overlay, or yield generated paths."""
    rec = path.endswith("/")
    base = path.rstrip("/")
    if "%" in base:
        return  # unexpanded macro, skip
    if any(ch in base for ch in "*?["):
        # glob relative to overlay
        parent = str(Path(base).parent)
        pattern = Path(base).name
        ov_parent = overlay_abs(parent)
        if ov_parent.is_dir():
            for child in ov_parent.iterdir():
                if fnmatch.fnmatch(child.name, pattern):
                    yield parent + "/" + child.name, child.is_dir()
        return
    ov = overlay_abs(base)
    if ov.exists() or ov.is_symlink():
        yield base, ov.is_dir()
        if ov.is_dir() and not ov.is_symlink():
            for dirpath, dirnames, filenames in os.walk(ov, followlinks=False):
                rel = "/" + str(Path(dirpath).relative_to(overlay))
                yield rel, True
                for fn in filenames:
                    yield rel + "/" + fn, False
        return
    # Generated at %install (not in overlay): still a payload path.
    yield base, rec

violations = set()
for package, local_macros, sec in sections:
    for line in sec:
        flags = line.split()
        if not flags:
            continue
        # last token is the path; earlier tokens are %dir/%config/...
        path_tok = flags[-1]
        is_dir_flag = any(t == "%dir" for t in flags[:-1]) or path_tok.startswith("%dir")
        if path_tok.startswith("%dir"):
            path_tok = flags[-1] if len(flags) > 1 and flags[0] == "%dir" else path_tok.split(None, 1)[-1]
        path = path_tok
        for k, v in local_macros.items():
            path = path.replace(k, v)
        rec = path.endswith("/")
        if is_dir_flag:
            mark_dir(path, recursive=False)
            if os_owned(path.rstrip("/")):
                violations.add((package, path.rstrip("/")))
            continue
        for p, is_dir in expand_glob(path):
            if not p.startswith("/"):
                continue
            if is_dir or rec or p.endswith("/"):
                mark_dir(p, recursive=rec or is_dir)
                if os_owned(p.rstrip("/")):
                    violations.add((package, p.rstrip("/")))
            else:
                payload_files.append(p)

# Generated install paths (vault + yum repo) always belong in the payload.
generated = [
    "/etc/yum.repos.d/avalonos.repo",
    "/usr/share/avalonos/docs/.obsidian/app.json",
    "/usr/share/avalonos/docs/.obsidian/appearance.json",
    "/usr/share/avalonos/docs/.obsidian/core-plugins.json",
]
vault = root / "docs/avalonos-docs-vault"
if vault.is_dir():
    for dirpath, dirnames, filenames in os.walk(vault, followlinks=False):
        rel = Path(dirpath).relative_to(vault)
        dest_dir = Path("/usr/share/avalonos/docs") / rel
        mark_dir(str(dest_dir) if rel.parts else "/usr/share/avalonos/docs", recursive=False)
        for fn in filenames:
            generated.append(str(dest_dir / fn))
# branding already %dir /usr/share/AvalonOS; vault parent:
mark_dir("/usr/share/avalonos")
mark_dir("/usr/share/avalonos/docs")
mark_dir("/usr/share/avalonos/docs/.obsidian")
payload_files.extend(generated)

# A recursive owned dir covers all descendants as owned.
def is_owned(d: str) -> bool:
    if d in owned_dirs:
        return True
    for r in recursive_dirs:
        if d == r or d.startswith(r + "/"):
            return True
    return False

fail = 0
for package, path in sorted(violations):
    print(f"check-packaged-dirs: FAIL {package} owns Fedora-owned directory {path}", file=sys.stderr)
    fail = 1
needed = set()
for f in payload_files:
    if not f.startswith("/"):
        continue
    p = f
    seen = set()
    while True:
        parent = str(Path(p).parent)
        if parent in seen or parent == p:
            break
        seen.add(parent)
        p = parent
        if p == "/" or os_owned(p):
            break
        needed.add((p, f))

# Also require every overlay directory that holds a packaged file, except
# OS-owned prefixes. Overlay dirs that sit under a recursive %files entry
# are owned.
for dirpath, dirnames, filenames in os.walk(overlay, followlinks=False):
    rel = "/" + str(Path(dirpath).relative_to(overlay))
    if rel == "/":
        continue
    if os_owned(rel):
        continue
    # empty marker dirs with no packaged descendants may be unpackaged;
    # only require a dir if it contains a file/symlink or is itself listed.
    has_leaf = False
    try:
        if any(True for _ in Path(dirpath).iterdir()):
            # require if this dir is an ancestor of a payload file or contains any leaf
            has_leaf = True
    except OSError:
        continue
    if not has_leaf:
        continue
    # Skip overlay trees not referenced by %files (should not happen).
    # We only flag a dir if some packaged file lives under it or it is needed as a parent.
    # Collect later via needed set only, plus explicit overlay parents of files
    # that appear in payload via expand_glob.

for d, src in sorted(needed):
    if os_owned(d) or is_owned(d):
        continue
    print(f"check-packaged-dirs: FAIL unpackaged directory {d} (needed for {src})", file=sys.stderr)
    fail = 1

if fail:
    sys.exit(1)
print(f"check-packaged-dirs: ok   tree {root} ({len(owned_dirs)} declared dirs)")
PY
}

cmd="${1:-}"
shift || true
case "$cmd" in
    --tree)
        check_tree "${1:-$ROOT}"
        ;;
    --rpm)
        [ $# -ge 1 ] || usage
        fail=0
        for rpm in "$@"; do
            check_rpm "$rpm" || fail=1
        done
        exit "$fail"
        ;;
    --iso-repo)
        [ $# -eq 1 ] || usage
        check_iso_repo "$1"
        ;;
    *)
        usage
        ;;
esac
