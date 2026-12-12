# x1-diag-test-expect

Updated the diagnostic test to expect `invalid_key` for the invalid bare key containing spaces and added a duplicate main-header case. The second header also produces `invalid_key`: assignment parsing splits at the first `=`, leaving an empty key. No mapping change was needed. Checked that no other test in the file asserts `invalid_assignment`.

CERT self-check: ERR33-C: test results are checked; runtime error handling is unchanged. MSC41-C: the existing assertion verifies the diagnostic does not expose the runner's secret text; diagnostics remain fixed labels.

Gaps: Cargo tests were not run because the brief states Cargo is unavailable on this machine.
