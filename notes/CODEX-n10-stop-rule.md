# n10 stop rule: P-L54

The existing rule already applies all the requested restrictions: exact manage-units action, exact two unit names, stop verb, and active local wheel membership. No further narrowing was found that preserves the non-interactive exit path, so authorization behavior is unchanged. Comments document the exception and its limits. This is a documented residual: any active local wheel user can stop either helper, including during a transaction in another session. The rule does not identify the Software Center process or its shutdown path. Other polkit rules may independently authorize actions.

`helper_shutdown.rs` sends `StopUnit(unit, "replace")` using a plain zbus `Proxy::call` on a dedicated system connection; it does not set the allow-interactive-authorization flag or provide a prompt. Requiring authentication would therefore break this best-effort cleanup. The existing Rust tests cover both units, inactive services, transactions and exit cleanup. The upstream systemd implementation builds the manage-units polkit details from unit and verb, without a job mode: https://github.com/systemd/systemd/blob/main/src/core/dbus-util.c and https://github.com/systemd/systemd/blob/main/src/core/unit.c. No `mode` condition was added; its presence on the target system was not established.

Added an offline gate that executes the actual JavaScript rule using a polkit stub, testing both allowed units and denied actions, near-match unit names, wrong action IDs and subject conditions. Mutated permissive rules serve as negative controls; because the original behavior was already correct, the positive regression test also passes against the original rule. It is registered in run-gates and exits 77 if node is unavailable. The existing update-center suite already uses node, but gate-container-deps.sh does not explicitly install it; a skipped new gate does not constitute behavioral verification. Release notes record the unchanged behavior.

Validation: the new gate and all its negative controls passed locally with node; both shell scripts passed `bash -n`, and `git diff --check` passed. Full offline gates and Rust tests were not run: they require the Fedora gate environment and build tools. No live systemd/polkit integration was exercised.

CERT self-check:

- MEM: no manual memory management or native code added.
- ERR / ERR33-C: the rule defaults to NOT_HANDLED, leaving other authorization policy to polkit; the test fails on errors and explicitly skips missing node.
- STR02-C: action, unit and verb use exact string comparisons, without regex; near-matches are tested.
- INT30-C / INT32-C: no arithmetic on external values added.
- ENV33-C / ENV03-C: production rule invokes no shell or external program; the offline gate runs node to evaluate the rule, using the gate environment's PATH.
- POS / CON: no concurrent or process-control behavior changed; tests do not connect to a live bus.
- FIO21-C / FIO06-C / FIO45-C / FIO01-C: no production file I/O or writes added; the test reads the checked-out rule only.
- SP 800-193 Protect / Detect / Recover: no firmware or platform-integrity mechanism is changed; the gate detects rule regressions, while recovery remains outside this change.
