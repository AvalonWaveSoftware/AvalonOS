# Partitions

> [!IMPORTANT]
> The default installer erases the whole chosen disk. Disks smaller than 32 GiB are refused.

The disk uses GPT. On UEFI, a 600 MiB vfat EFI system partition is mounted at `/boot/efi`. On BIOS, there is a 1 MiB biosboot partition. `/boot` is 2 GiB and uses ext4.

One LVM physical volume contains the `avalonos` volume group with 4 MiB extents. Every logical volume uses ext4. There is no LUKS or swap logical volume; swap uses zram only, and hibernation is not available.

| Mount | Minimum | Share of VG | Maximum | Mount options |
| --- | --- | --- | --- | --- |
| `/` | 10 GiB | 12% | 32 GiB | No extra nodev, nosuid, or noexec |
| `/var` | 5 GiB | 10% | 40 GiB | `nodev,nosuid` |
| `/var/tmp` | 2 GiB | 2% | 8 GiB | `nodev,nosuid,noexec` |
| `/var/log` | 2 GiB | 2% | 8 GiB | `nodev,nosuid,noexec` |
| `/var/log/audit` | 4 GiB | 4% | 12 GiB | `nodev,nosuid,noexec` |
| `/home` | 5 GiB | — | — | `nodev,nosuid` |

The reserve is the smaller of 25% of the volume group and the space left after the fixed logical volumes and 5 GiB for `/home`, rounded down to 4 MiB. It is about 5% at 32 GiB, 16% at 36 GiB, and 25% from 40 GiB up. It stays unallocated for growth and pre-upgrade snapshots; `/home` does not necessarily use all remaining space.

ext4 volumes grow online with `lvextend -r`. Shrink them only offline from a live or rescue system with the filesystem unmounted, using `lvreduce -r`. Never shrink `/` while booted. See [Resizing-partitions](Resizing-partitions.md) before resizing or merging anything.

`/tmp` is a tmpfs sized at 50% with `nosuid,nodev,noexec`. `/dev/shm` has `nodev,nosuid,noexec` in `/etc/fstab`.
