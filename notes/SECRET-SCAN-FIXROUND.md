# Secret-scan triage, 0.4.5 fix round (work/0.4.5-fixes)
Tool: gitleaks (default rules + .gitleaks.toml), no-git scan of the tree. Values are not recorded here.

| Rule | File | Line | Verdict |
|---|---|---|---|
| curl-auth-user | rust/sc-helper/src/autorun.rs | 2139 | False positive: synthetic redaction-test input (curl --user with generated filler, https://mirror.example.com) in the P-L64 child-output redaction unit test |
| curl-auth-user | rust/sc-helper/src/autorun.rs | 2176 | False positive: same test table (two matches on the line), synthetic u:<padding> input |

Real secrets: none. These lines exist to prove the redactor removes credentials from child output.
