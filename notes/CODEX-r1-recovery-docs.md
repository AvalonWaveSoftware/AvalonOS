# r1 recovery documentation notes

- Added a recovery-path overview to the boot integrity document, covering the interactive tty1 unit, the sudo command, and the install ISO rescue chroot. Added the same routes and the installed document path to the packaging README.
- Checked the recovery entry point and implementation, plus the RPM spec's vault installation path. Preserved the RPM checks, existing baseline, review and confirmation requirements, and the distinction between re-trusting reviewed files and restoring a known-good image.
- Searched both documents for stale implementation language; none remained. Searched the repository, including ignored files, excluding notes, rust/target, .git and the supplied evidence: no obsolete command hits. Explicit checks of man pages under overlay, packaging and docs, How-to-Install.md, and the vault Install.md also found no hits. No additional source files needed changes.
- The literal whole-repository search excluding only notes, rust/target and Git metadata has one hit in evid/SEC.md:43, where the supplied historical QA finding quotes the obsolete command. Evidence was left unchanged as requested, so the literal zero-hit criterion cannot be met without altering that evidence.
- CERT self-check: STR: displayed commands are literal, copy-pasteable commands without shell metacharacter tricks. MSC41: no secrets were added to the documents or notes.
- Gap: the ISO-rescue chroot route remains untested end to end; QA must test it once on the target ISO and installed system. Documentation-only change; no code tests run.
