# g5 install-upgrade gate fixture order

Moved boot fixture preparation and its result records immediately after container startup for both fresh and upgrade paths, before AvalonOS RPM installation. Existing checks and marker handling remain unchanged.

Verification: `bash -n testing/offline/install-upgrade-gate.sh` passed.
