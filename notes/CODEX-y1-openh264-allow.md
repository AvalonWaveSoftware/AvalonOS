# y1-openh264-allow

The DNF scan recognizes the exact Fedora Cisco OpenH264 repository ID and
requires the Fedora 44 metalink and signing key, empty base URL and mirrorlist,
empty package filters, and release-policy priority, cost and availability.
The RPM policy contains its three fixed settings without installing a repo file.
The F44 fixtures and targeted negative cases exercise the policy.

## Trust widening

This accepts an additional enabled package source: Cisco OpenH264 packages via
Fedora's exact metalink and Fedora's local signing key. Its source and debuginfo
siblings remain unrecognized when enabled. Unsigned metadata remains a warning.

## CERT self-check and gaps

STR02-C/STR34-C: external values are compared exactly and findings use fixed
labels. ERR33-C: no new runtime unwraps; missing or invalid required values fail
closed. INT30-C/INT32-C: the fixed release constant and existing bounded parsers
introduce no unbounded numeric arithmetic. MSC41-C: findings do not echo values.
Cargo is unavailable on this machine; Rust tests require execution in CI.
