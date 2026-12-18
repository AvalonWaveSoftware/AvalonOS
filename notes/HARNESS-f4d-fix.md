# f4d fix

Fail-closed allowlist for polkit PTY transcript classification. No shipped product, helper, scanner, boot-baseline, polkit agent, or packaging code changed. The host evidence evaluator and the embedded guest `pkexec-pty-driver.py` share one implementation.

## Medium-1 — Cc/Cf inside OSC envelopes

`_strip_edge_ansi`, `normalize_transcript_line`, and `polkit_line_is_password_prompt` no longer treat an OSC body as `[^\x07\x1b]*`. A matched CSI or OSC wrapper is stripped only when every CSI parameter, intermediate, and final byte, and every OSC body byte, is printable ASCII (`0x20`-`0x7e`). CAN (`\x18`), SUB (`\x1a`), C1 ST (`\x9c`), BS (`\x08`), and any non-ASCII byte (including U+200B) inside a wrapper fail the match. The line stays tainted, so a forged or canceled banner that a terminal would show after aborting the OSC is not classified as ready and is not accepted by `evaluate_updateall_evidence`.

## Low-2 — non-ASCII banner cores

After edge wrappers are removed, banner, auth-end, and prompt classification accept a core only when every character is printable ASCII. Cc, Cf, Zl, Zp, Mn, default-ignorable, and every other non-ASCII character taint the line. U+034F and U+2028 inside `====` / `AUTHENTICATING` therefore fail closed.

`parse_sections` splits evidence on LF only (CRLF still drops the CR). It does not use `str.splitlines()`, which would delete U+2028/U+2029 before the transcript classifier ran.

## Low-1 — coloured Password: prompts

A line `polkit_line_is_password_prompt` accepts is not tainted when its visible text is printable ASCII. `\x1b[1;31mPassword:\x1b[0m ` stays ready for the live prompt check. `\x1b[1;31mPassword: \x1b[0m[REDACTED]` stays valid for redacted evidence (`allow_redacted=True`) and is not a live prompt. Tabs, extra trailing text, and any non-allowlisted escape stay tainted.

## Tests

`testing/vm/test_autoupdate_proof.py` `test_osc_allowlist_taints_controls_and_accepts_colored_password` covers host `check_prompt`, the embedded guest driver, and `evaluate_updateall_evidence` for `\x18`, `\x1a`, `\x9c`, `\x08`, and U+200B inside OSC wrappers, U+034F and U+2028 in banner tokens, and the coloured Password forms.

Validation: `cd testing/vm && python3 -B -m unittest -q test_autoupdate_proof` — 55 tests, OK. `git diff --check` clean.

## CERT and SP 800-193

| Rule | Result |
| --- | --- |
| IDS | Untrusted PTY lines are allowlisted before banner, auth-end, or prompt classification. A wrapper or core outside printable ASCII is tainted. |
| STR | OSC/CSI matching stays linear (disjoint ECMA-48 classes; OSC body cannot include its terminators). C0/C1 and non-ASCII bytes are not stripped out of view. |
| ERR33-C | A tainted or malformed line fails closed (`wrong_action` / evidence check false). It is not ignored. |
| MSC41-C | No secrets, keys, or passwords were added. The driver still reads an ephemeral test credential from a mode-checked file and redacts it. |
| SP 800-193 Detect | `pkexec prompt transcript verified` and the guest prompt gate reject OSC-aborted forged or canceled banners. No boot-integrity or scan verdict was relaxed. |
