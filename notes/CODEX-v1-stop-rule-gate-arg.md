# Polkit stop-rule gate argument

- Changed `run-gates.sh` to pass the source root to the polkit stop-rule test.
- The test falls back to its script-derived source root when the supplied root does not contain the rule, and reports `FAIL` with exit status 1 if the rule is still missing. The Node-missing skip remains exit status 77. The rule, JavaScript checks, and negative controls were not changed.

## Verification

- `bash -n` passed for both changed scripts.
- With Node v26.9.0, the gate passed with no argument and with the bogus directory `/nonexistent/bogus directory`; both runs passed the negative controls.
- An isolated copy with no rule reported `FAIL` and exited 1. With Node unavailable in `PATH`, it reported `SKIP` and exited 77.

## CERT self-check and gaps

- ERR33-C: missing rule fails explicitly; Node absence retains the documented skip; Node failures propagate.
- STR02-C: paths are quoted, including the argument and rule path.
- FIO: the gate reads the existing rule and does not modify it.
- The full offline gate suite was not run; it requires the RPM repository and other environment-specific dependencies.
