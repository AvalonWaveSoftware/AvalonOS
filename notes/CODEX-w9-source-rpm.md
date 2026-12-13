# w9-source-rpm notes

The existing `corecore.rs` implements the protected source on/off override, exact `TURN OFF` confirmation, scanner rollback, and history append. Added regression tests for scan rejection and rollback, strict request fields, foreign override sections, and duplicate sections.

This job is incomplete. `source.rs` still implements only Flatpak remote removal; the requested managed RPM add, edit, enable, disable, remove, undo, key handling, and history are not implemented. The existing `valid_source_name` explicitly says its confusable mapping is conservative, not a full UTS #39 skeleton. No claim is made that the complete SC-L3 requirement is met.

CERT self-check: the added tests invoke the existing fake runner, do not execute a shell or handle secrets, and exercise rejection before history is recorded. Production code was not changed. The broader RPM source operations and their filesystem, input-validation, command, and rollback requirements have not been implemented or audited.

Validation: no Cargo or Rust compiler was available in the environment; tests were reviewed but could not be run.
