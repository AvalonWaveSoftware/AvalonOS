#!/usr/bin/env bash
# Strip comments and literals before grepping for the Rust keyword.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
scan() {
    python3 - "$@" > "$tmp/stripped" <<'PY' || return 2
import pathlib, re, sys
raw = re.compile(r'(?:br|rb|r)(#{0,255})"')
char = re.compile(r"(?:b)?'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.))'")
for name in sys.argv[1:]:
    text = pathlib.Path(name).read_text(encoding='utf-8')
    out = []
    i = 0
    def hide(segment):
        out.append(''.join('\n' if c == '\n' else ' ' for c in segment))
    while i < len(text):
        if text.startswith('//', i):
            end = text.find('\n', i)
            end = len(text) if end < 0 else end
            hide(text[i:end]); i = end
        elif text.startswith('/*', i):
            start = i; i += 2; depth = 1
            while i < len(text) and depth:
                if text.startswith('/*', i): depth += 1; i += 2
                elif text.startswith('*/', i): depth -= 1; i += 2
                else: i += 1
            if depth: raise ValueError(f'{name}: unterminated block comment')
            hide(text[start:i])
        elif (i == 0 or not (text[i-1].isalnum() or text[i-1] == '_')) and (m := raw.match(text, i)):
            start = i; closing = '"' + m.group(1)
            end = text.find(closing, m.end())
            if end < 0: raise ValueError(f'{name}: unterminated raw string')
            i = end + len(closing); hide(text[start:i])
        elif text[i] == '"':
            start = i; i += 1
            while i < len(text):
                if text[i] == '\\': i += 2
                elif text[i] == '"': i += 1; break
                else: i += 1
            else: raise ValueError(f'{name}: unterminated string')
            hide(text[start:i])
        elif (m := char.match(text, i)):
            hide(m.group()); i = m.end()
        else:
            out.append(text[i]); i += 1
    print(''.join(out))
PY
    grep -nE '(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)' "$tmp/stripped"
}
if [[ ${1:-} == --negative-control && $# == 1 ]]; then
    cat > "$tmp/planted.rs" <<'RS'
// unsafe comment
/* unsafe /* unsafe */ unsafe */
let message = "unsafe text";
let raw = r##"unsafe \" /* text"##;
RS
    rc=0
    scan "$tmp/planted.rs" >/dev/null || rc=$?
    if (( rc != 1 )); then echo 'FAIL: comments or literals misclassified, or scanner failed' >&2; exit 1; fi
    printf 'unsafe { example(); }\n' >> "$tmp/planted.rs"
    if scan "$tmp/planted.rs" > /dev/null; then echo 'PASS: planted unsafe detected'; exit 0; fi
    echo 'FAIL: planted unsafe was missed' >&2; exit 1
fi
if (( $# )); then echo "usage: $0 [--negative-control]" >&2; exit 2; fi
files=()
while IFS= read -r -d '' file; do files+=("$file"); done < <(find "$root/rust" -type f -name '*.rs' \( -path '*/src/*' -o -path '*/tests/*' \) ! -path '*/target/*' -print0)
if (( ${#files[@]} == 0 )); then echo 'FAIL: no Rust sources found' >&2; exit 1; fi
rc=0
scan "${files[@]}" || rc=$?
if (( rc == 0 )); then echo 'FAIL: unsafe found in Rust code' >&2; exit 1; fi
if (( rc != 1 )); then echo "FAIL: scan failed (rc=$rc)" >&2; exit "$rc"; fi
echo 'PASS: no unsafe found in Rust code'
