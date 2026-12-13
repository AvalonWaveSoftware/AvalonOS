# GPU and NVIDIA

niri does not pin a GPU or connector. NVIDIA (`akmod-nvidia`, from
RPM Fusion) is for PRIME offload, not the compositor.

## Secure Boot must be off for NVIDIA

**Turn Secure Boot off in the firmware before installing AvalonOS on
a machine with an NVIDIA GPU.** The installer builds `akmod-nvidia`
on the machine; that kernel module is not signed with a key the
firmware trusts. With Secure Boot on, the module will not load, and
nouveau stays in use. Machines without an NVIDIA GPU can keep Secure
Boot on.

If you already installed with Secure Boot on, the log
`/var/log/avalonos-hw.log` will say "Secure Boot is on" (or "Secure
Boot state unreadable", which is treated the same). Turn Secure Boot
off, boot AvalonOS, and follow the steps in [Install](Install.md).

## Software rendering

On a display that has no usable hardware GL (or when you boot with
`avalonos.gpu=sw`), AvalonOS can run the compositor on a software
path. The selected policy is written to `/run/avalonos/gpu.env`. On
the no-3D path:

- niri may use `MESA_LOADER_DRIVER_OVERRIDE=kms_swrast`
- the Alacritty wrapper (`avalonos-alacritty`) sets
  `LIBGL_ALWAYS_SOFTWARE=1` for that terminal and what it launches
- that wrapper does not pass `MESA_LOADER_DRIVER_OVERRIDE=kms_swrast`
  to the client (that override is for niri only)

Hardware GL and virtio-gpu 3D (virgl) get neither the override nor
`LIBGL_ALWAYS_SOFTWARE`. This does not start a desktop on a
display-only adapter (for example QEMU `-vga std` / QXL with no
render node); use a virtio GPU (2D or 3D) in a virtual machine.
