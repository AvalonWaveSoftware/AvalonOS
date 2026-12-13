# Installed and Categories work

Added standalone `TabView` implementations for installed apps and categories, plus a documentation selection/review dialog. They render supplied records, sanitize external text, show source failures and errors, and handle navigation. The documentation dialog submits selected exact NEVRAs to `sc-docs docs-restore` after review. Removal requires a supplied resolved plan and refuses a protected item or a missing plan; Cancel is the default. Added TestBackend and keyboard unit tests in the new files.

## Gaps

This task is not complete or integrated. The checked-in `tabs.rs` contains no tab constructor list and the running `src/main.rs` uses the legacy update screen directly. The one-line edit declares the modules; it does not register them with a shell. `Backend` and `FlatpakBackend` only expose update data, and the file restrictions prohibit modifying their definitions or their implementations. An extension trait in a separate file cannot add overridable methods to the existing trait or implement the missing actual data sources. Consequently no installed inventory, category metadata, documentation scan, removal resolution, search, app details, or refresh is wired up. The provided models are inputs for future integration; categories are not yet verified as coming exclusively from AppStream/Flathub. The removal plan needs a real trusted resolver and revalidation before a caller enables removal; the current helper itself does not provide a review-plan interface. The docs dialog needs real installed subpackage and size discovery, scrolling and result reporting. Full review of transaction effects, including personal-file exceptions, cannot be verified without a resolver. Do not treat these views as production-ready.

## CERT self-check and verification

Runtime additions use no `unwrap` or `expect`, no shell or direct process execution, and sanitize rendered external strings. Privileged requests use the existing bounded helper client; actual name validation and authorization remain helper responsibilities. Cursor arithmetic is saturating and size aggregation is checked. No file writes or secrets were introduced by the views. The trustworthiness and freshness of externally supplied removal plans remain unresolved, so integration must fail closed until those are addressed.

`git diff --check` passed for tracked changes. Cargo and rustc are not installed on this machine; the Rust code and tests could not be compiled or executed. No end-to-end or real helper tests were run.
