# Resizing or merging partitions

The installed layout is in [Partitions](Partitions.md): `/boot` (ext4) and, on UEFI, `/boot/efi` (vfat) are plain GPT partitions; everything else is an ext4 logical volume in the `avalonos` LVM volume group (`root`, `var`, `var_tmp`, `var_log`, `var_log_audit`, `home`). `/tmp` is a tmpfs, not a partition. This page does not cover `/boot` or `/boot/efi`.

## Growing a volume (keeps compliance)

Grow an ext4 volume online from free space in the volume group, for example `sudo lvextend -r -L +5G avalonos/var_log`. To shrink a volume, boot a live or rescue system, unmount the filesystem, and use `lvreduce -r`. Never shrink `/` while booted. Keep some free space: the unallocated reserve is there for growth and pre-upgrade snapshots. Plain partitions can only grow into free space right after them, so in practice `/boot` stays at its size.

## Merging a volume into root (breaks compliance)

> [!WARNING]
> Merging any separate CIS volume into `/` (or removing the `/tmp` tmpfs) fails the CIS Workstation L2 partition and mount-option checks. The first-boot compliance report (`~/AvalonOS-CIS-report.html`) and every later [Scan](Scan.md) will flag it. The shipped tailored profile checks these rules:
>
> - `partition_for_home`, `partition_for_var`, `partition_for_var_tmp`, `partition_for_var_log`, `partition_for_var_log_audit`, `partition_for_tmp`, `partition_for_dev_shm`
> - `mount_option_home_nodev`, `mount_option_home_nosuid`, `mount_option_var_nodev`, `mount_option_var_nosuid`, `mount_option_var_tmp_nodev`, `mount_option_var_tmp_nosuid`, `mount_option_var_tmp_noexec`, `mount_option_var_log_nodev`, `mount_option_var_log_nosuid`, `mount_option_var_log_noexec`, `mount_option_var_log_audit_nodev`, `mount_option_var_log_audit_nosuid`, `mount_option_var_log_audit_noexec`, `mount_option_tmp_nodev`, `mount_option_tmp_nosuid`, `mount_option_tmp_noexec`, `mount_option_dev_shm_nodev`, `mount_option_dev_shm_nosuid`, `mount_option_dev_shm_noexec`
>
> (each ID is prefixed with `xccdf_org.ssgproject.content_rule_`). Root has no `nodev`, `nosuid` or `noexec`, so data moved into `/` loses those options.

`/var` and `/var/log/audit` hold the audit logs. Do the copy offline from the install USB's rescue shell so `auditd` is not writing while you copy.

1. Make a full backup first.
2. Boot the AvalonOS install USB, choose **Troubleshooting → Rescue a Fedora system**, and pick **Skip to shell** (the ISO is a net installer, not a live desktop).
3. Activate and mount: `vgchange -ay avalonos`, then `mkdir -p /mnt/root /mnt/old`, `mount /dev/avalonos/root /mnt/root` and `mount /dev/avalonos/var_log /mnt/old` (use the volume you are merging).
4. Copy, keeping ownership, ACLs, xattrs and SELinux labels: `rsync -aAXH --numeric-ids /mnt/old/ /mnt/root/var/log/` (the target is the volume's mount point inside root).
5. Remove or comment out that volume's line in `/mnt/root/etc/fstab`.
6. `umount /mnt/old`, then delete the volume: `lvremove avalonos/var_log`.
7. Trigger an SELinux relabel: `touch /mnt/root/.autorelabel`. Unmount and reboot.
8. After the relabel boot, grow root online if you need the space: `sudo lvextend -r -L +2G avalonos/root`.

## If boot drops into emergency mode

A line left in `/etc/fstab` for a deleted volume stops the boot in emergency mode. Remove that line and reboot: from the emergency shell (`vi /etc/fstab`, then `systemctl daemon-reload` and `reboot`), or from the USB rescue shell (steps 2–3, then edit `/mnt/root/etc/fstab`). If root is locked (see [Root-account](Root-account.md)), the emergency shell will not open; use the USB rescue shell.
