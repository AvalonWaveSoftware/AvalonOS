# SC-L3 source-name collision check

- Replaced the hand-written look-alike map with Unicode 17.0 full default case folding and an NFD / confusable-prototype / NFD skeleton. The sorted table contains all 1,537 confusables whose prototype consists entirely of ASCII letters, digits, or spaces. Built-in names are compared both with and without ASCII spaces.
- Added a second comparison that maps the original skeleton before folding, covering uppercase Greek digamma, whose ASCII prototype is lost if it is folded first. Unicode 17 has no U+1959 mapping; a separate conservative U+1959-to-u comparison covers the requested Tai Le example. These checks intentionally extend the stated fold-then-skeleton algorithm.
- Preserved existing control, format/bidi, and dollar-sign rejection. Added unit tests for the requested names, table ordering, normalization and full case folding.

CERT self-check: the new path uses no external programs, I/O, secrets, unchecked Result, unsafe code, or explicit unwrap/expect. Names are bounded to 80 Unicode scalars before normalization; table lookup uses binary search on generated sorted unique keys. Existing character rejection remains intact.

Validation: checked the complete Unicode 17 source data and generated table counts and uniqueness; an independent Python model passed the requested collision and allowed-name examples. Rust tests could not be run because cargo and rustc are unavailable on this machine; Python's Unicode normalization version may differ from the Rust crate's Unicode data. The existing Cf range list was preserved rather than independently refreshed.
