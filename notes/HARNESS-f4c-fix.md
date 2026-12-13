# f4c fix

The shared host/guest prompt classifier rejects transcript lines containing Unicode Cc or Cf characters after removing trailing CRs and complete outer CSI/OSC wrappers. This taints the entire transcript before banner, auth-end, or prompt matching, including evidence validation. Incomplete or interior escape sequences are also tainted. Complete edge wrappers remain supported.

Regression coverage exercises BEL, zero-width space, other format characters, BOM, and tab in second banners, cancellation banners, prompts, and unrelated lines on host and embedded guest classifiers. It also checks accepted edge wrappers and incomplete escapes.

Validation: the four focused prompt-classification tests pass and `git diff --check` passes. The requested full `python3 -B -m unittest -q test_autoupdate_proof` ran 54 tests but failed with 12 failures, one error, and one skip in this macOS sandbox. The local server test cannot bind a socket (EPERM); other existing VM/driver tests encounter unavailable shell commands, restricted subprocess execution, or macOS Python `confstr` warnings. A Linux VM-capable environment is needed for a full green run.
