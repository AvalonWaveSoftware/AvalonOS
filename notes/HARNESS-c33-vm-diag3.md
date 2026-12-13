# c33 VM diagnostic evidence

The mode guest collector now records the verbose service journal, AVC/audit events, SELinux enforcement, DNF history and log, boot files, kernel-install/dracut journal, and baseline marker state after service start. The Update all collector records the same AVC and DNF history sections. Each diagnostic command or pipeline component has its return code recorded, including no-match and missing-file cases.

These sections are evidence only. No diagnostic CHECK was added: neither evaluator reads these sections, so their presence, absence, or command return codes do not participate in the step verdict or the existing manual reboot gate. Existing proof checks and reboot behavior remain unchanged.

Offline verification: `python3 -m unittest testing.vm.test_autoupdate_proof.ProofTests testing.vm.test_autoupdate_proof.UpdateAllEvidenceTests.test_generated_updateall_scripts_syntax_path_quoting_and_no_reboot` (6 tests passed). This covers generated sections, nonzero diagnostic and pipeline return codes, unchanged verdicts, and `bash -n` for generated scripts. No VM run was performed.
