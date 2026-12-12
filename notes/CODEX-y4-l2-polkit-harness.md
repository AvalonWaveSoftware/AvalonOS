# y4-l2-polkit-harness

Added the QA guest polkit harness, factoring exec.path parsing into a sourceable
function that accepts both pkaction annotation formats. Added an offline test for
both formats and documented the shared Podman mount SELinux relabel race.

CERT self-check: parser input is quoted and passed as data (STR02-C); the test
checks its results and shell command failures (ERR33-C); no new environment
inputs or secrets are introduced (ENV03-C, MSC41-C). The copied guest harness
otherwise retains its existing behavior as required by the brief.

Gap: the guest harness requires a provisioned system and root; it was not run
against a live polkit installation here.
