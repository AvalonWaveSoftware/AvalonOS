# g2-ks-order-marker

Updated the required final installer step to the hardening verifier's marker-writing command, preserving the existing ordering check. Updated the offline one-reboot test's marker and finalization-order assertions to match the command. Other `hardening.ok` matches check marker files or forbid the old inline reference and remain appropriate.

CERT self-check: ERR33-C: existing checks retain their failure handling; no unchecked runtime operation was added. STR02-C: the replacement is a fixed literal, with no new external input.

Validation: the order checker passes on the kickstart source, and the marker handoff test passes. Full rendering and the one-reboot test could not complete here: `build-updates-img.sh --manifest` exits unsuccessfully before producing a manifest. Rendered kickstart validation remains a gap.
