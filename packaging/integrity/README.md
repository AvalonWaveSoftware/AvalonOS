# Boot integrity packaging (incomplete)

These files are staged for the planned integrity package and must not be installed or enabled until the three integrity binaries, package integration, and their tests are complete. The verifier gates login, so installing the units without working binaries can prevent login.

Recovery when the recovery unit cannot run: boot the install ISO, use its rescue shell to mount the installed system and chroot into it, then run `/usr/libexec/avalonos/boot-baseline rebaseline` and review the displayed differences. This offline route still needs implementation and an end-to-end test in the target environment.

Checking the boot files before ordinary login can detect changes to the recorded boot files, but cannot guarantee detection before an attacker-selected boot entry runs. All installed kernels, initramfs images, and BLS entries must be in the failure set. The selected entry must also be checked when GRUB's saved entry changes.

A manual `akmods-run`, `dracut`, `grub2-mkconfig`, or `grubby` invocation is a boot-file writer outside the package transaction hook. Once the implementation is available, review its changes and run `sudo /usr/libexec/avalonos/boot-baseline rebaseline` after such a manual operation. An unreconciled hook failure must be recorded durably and surfaced at recovery and first login.
