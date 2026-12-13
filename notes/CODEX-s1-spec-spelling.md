# s1-spec-spelling

Reworded only the software-center package description in the RPM spec: the
terminal interface and privileged helper programs now use plain words in
place of the two terms reported by rpmlint. Preserved the described tabs,
package operations, administrator authentication, signature checking and
restart notice. Reviewed the remaining wording for likely spelling issues;
the product names are retained as specified in the brief. No rpmlint filters
or package behavior were changed.

CERT self-check: the change is plain descriptive text, with no shell commands,
metacharacter-based execution, external input, or runtime behavior change
(STR). No other CERT concerns arise from this text-only edit.

Validation: compared the spec against HEAD and verified that all changes are
inside the requested description, checked the required terms and features,
and ran `git diff --check`. Gap: rpmlint and local spelling dictionary tools
are unavailable on this machine, so the actual rpmlint spelling check must
run in the RPM build environment.
