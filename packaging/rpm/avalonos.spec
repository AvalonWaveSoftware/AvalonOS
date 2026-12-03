# AvalonOS: the distribution's own scripts, configs, themes and programs.
# Built by scripts/build-rpms.sh; Source0 is made from this repository.
# Third-party content (vendored Neovim plugins) keeps its own licences.
#
# QA test builds only: `rpmbuild --with testseed` (scripts/build-rpms.sh with
# AVALONOS_TEST_BUILD=1) adds the avalonos-testseed subpackage. Release builds
# (the default) neither build it nor carry its sources (decision 2026-11-14
# 11:31 CT: "Strip the test-seed from release ISOs, keep it for test builds only").
%bcond testseed 0
# Public AvalonOS key this build trusts (P-L11): the production key, or in QA
# test builds (--with testseed) ONLY the separate TEST key.
%if %{with testseed}
%global avalonos_key RPM-GPG-KEY-avalonos-test
%else
%global avalonos_key RPM-GPG-KEY-avalonos
%endif
# Single switch for the enabled system DNF repo (GitHub Pages on the
# AvalonOS repository itself). $releasever and $basearch are appended
# at runtime by DNF. Change this macro only; packaging/rpm/avalonos.repo.in
# is substituted in %%install.
%global avalonos_repo_baseurl https://avalonwavesoftware.github.io/AvalonOS/repo

Name:           avalonos
Version:        0.2.0
Release:        4%{?dist}
Summary:        Meta-package that installs the complete desktop
License:        Apache-2.0
URL:            https://github.com/AvalonWaveSoftware/AvalonOS
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  systemd-rpm-macros
BuildRequires:  desktop-file-utils

Requires:       %{name}-branding = %{version}-%{release}
Requires:       %{name}-session = %{version}-%{release}
Requires:       %{name}-greeter = %{version}-%{release}
Requires:       %{name}-firstboot = %{version}-%{release}
Requires:       %{name}-desktop-tools = %{version}-%{release}
Requires:       %{name}-desktop-config = %{version}-%{release}
Requires:       %{name}-network = %{version}-%{release}
Requires:       %{name}-firefox = %{version}-%{release}
Requires:       %{name}-nvim = %{version}-%{release}
Requires:       %{name}-hw = %{version}-%{release}
Requires:       %{name}-docs = %{version}-%{release}
# Ships with the desktop (decision 2026-11-14 11:30 CT: "Ship avalonos-tailwhip").
Requires:       %{name}-tailwhip = %{version}-%{release}
Requires:       %{name}-update-center = %{version}-%{release}
Requires:       %{name}-cis = %{version}-%{release}

%description
AvalonOS is a minimal Fedora-based desktop built on niri, greetd/tuigreet,
waybar and rofi. This meta-package pulls in every AvalonOS component that
the installer ships. The Fedora package set itself comes from the kickstart.

%package branding
Summary:        AvalonOS palette, wallpaper and color themes
License:        Apache-2.0

%description branding
Palette files, the AvalonOS wallpaper, the console palette, and color
schemes for Qt (KDE color scheme, qt6ct), rofi and btop.

%package session
Summary:        AvalonOS niri session and GPU selection
License:        Apache-2.0
Requires:       %{name}-branding = %{version}-%{release}
Requires:       niri >= 26.04
Requires:       kanshi
Requires:       xwayland-satellite
Requires:       xorg-x11-server-Xwayland
Requires:       mesa-dri-drivers
Requires:       mesa-libgbm
Requires:       mesa-libEGL
Requires:       python3
Requires:       systemd
Requires:       coreutils
Requires:       swaybg
Requires:       swayidle
Requires:       swaylock
Requires:       waybar
Requires:       dunst

%description session
The AvalonOS Wayland session: avalonos-session (started by greetd), the
system niri configuration, niri.service drop-ins, the session .desktop
file, portal configuration and the session environment. At boot the root
service avalonos-gpu-select probes the primary GPU and, only when it has no
3D support, makes niri use Mesa kms_swrast (software rendering). The user
unit avalonos-kanshi.service starts Fedora kanshi under niri so monitor
profiles apply on hotplug. Do not also enable Fedora's kanshi.service.

%package greeter
Summary:        AvalonOS greetd/tuigreet login screen
License:        Apache-2.0
Requires:       %{name}-branding = %{version}-%{release}
Requires:       greetd
Requires:       tuigreet
Requires:       terminus-fonts-console
Requires:       kbd
Requires(post): shadow-utils
Requires(post): greetd

%description greeter
The AvalonOS greeter: a greetd configuration that runs tuigreet with the
AvalonOS console palette and font, and the console setup helper.

%package firstboot
Summary:        AvalonOS first-boot user creation
License:        Apache-2.0
Requires:       %{name}-greeter = %{version}-%{release}
Requires:       python3
Requires:       python3-pwquality
Requires:       cracklib-dicts
Requires:       shadow-utils
Requires:       util-linux
Requires:       grub2-tools
Requires:       xdg-user-dirs
Requires:       flatpak
Requires:       iproute
%{?systemd_requires}

%description firstboot
On the first boot after installation, avalonos-firstboot-user.service
runs avalonos-make-user on tty1 before the greeter starts. It asks for
the daily user name and password and creates the user in the wheel
group, then prompts for the root password (T1 / D7) and a GRUB
password (T4), per Master Chief 2026-11-29. This replaces the earlier
"root stays locked" outcome when those prompts succeed. If T1 is
skipped or fails, root stays locked, no GRUB password file is left,
and first boot re-runs. If T1 succeeded and T4 then fails or is
skipped, the new root password is kept; no completion marker is
written, the GRUB password file is removed, and first boot resumes at the GRUB
prompt (RELOCK_ROOT_ON_GRUB_FAILURE in avalonos-make-user). No default
credential ships and this package has no way to pre-seed a user.
Test-only ISOs (avalonos-testseed) may skip the T1/T4 prompts; they
are not CIS-complete for those rules.

When the network is up, avalonos-flathub-obsidian.service adds the Flathub
remote and installs md.obsidian.Obsidian. It does not run before greetd, so
an offline first boot still reaches login; Obsidian is installed later when
a network route is available. The ISO does not vendor Flathub content.

%package desktop-tools
Summary:        AvalonOS desktop helpers (rofi menus, network, monitor and hardware popups)
License:        Apache-2.0
Requires:       %{name}-branding = %{version}-%{release}
Requires:       python3
Requires:       python3-gobject
Requires:       gtk3
Requires:       NetworkManager
Requires:       NetworkManager-libreswan
Requires:       libreswan
Requires:       rofi
Requires:       alacritty
Requires:       btop
Requires:       gnu-free-mono-fonts

%description desktop-tools
Grouped rofi application menus, the network menu and status, the hardware
stats popup, the monitor menu (niri outputs and kanshi profile save), the
niri window stack helper and launchers.

%package desktop-config
Summary:        AvalonOS defaults for waybar, dunst, GTK, Qt, rofi and alacritty
License:        Apache-2.0
Requires:       %{name}-branding = %{version}-%{release}
Requires:       %{name}-desktop-tools = %{version}-%{release}

%description desktop-config
System-wide default configuration for the AvalonOS desktop. Files that
other packages also ship (waybar, dunst, autostart entries, menu entries)
live in AvalonOS's own XDG directories, which the session puts first.

%package network
Summary:        AvalonOS network defaults (NetworkManager with iwd)
License:        Apache-2.0
Requires:       NetworkManager
Requires:       NetworkManager-wifi
Requires:       NetworkManager-libreswan
Requires:       libreswan
Requires:       iwd

%description network
Network defaults for AvalonOS: a NetworkManager configuration drop-in that
makes NetworkManager use iwd as its Wi-Fi backend instead of wpa_supplicant,
and the signed Fedora IPsec VPN plugin (NetworkManager-libreswan, libreswan)
used by the network menu.

%package firefox
Summary:        AvalonOS Firefox enterprise policies
License:        Apache-2.0
Requires:       %{name}-branding = %{version}-%{release}
Requires:       firefox

%description firefox
Firefox enterprise policies for AvalonOS: no default-browser nag, no
first-run or post-update pages, and the AvalonOS palette as default page
colors. No browser extensions are installed.

%package nvim
Summary:        AvalonOS Neovim configuration and bundled plugins
# AvalonOS config: Apache-2.0. Bundled plugins: mason.nvim, mason-lspconfig.nvim,
# nvim-lspconfig, nvim-treesitter (Apache-2.0); nvim-tree.lua
# (GPL-3.0-or-later); nvim-web-devicons (MIT).
License:        Apache-2.0 AND GPL-3.0-or-later AND MIT
Requires:       %{name}-branding = %{version}-%{release}
Requires:       neovim
Requires:       git-core
Requires:       avalonos-nvim-parsers
# Pinned language servers (Code Security P-M2): replaces mason auto-install.
Requires:       avalonos-nvim-lsp
Requires:       nodejs-bash-language-server
Provides:       bundled(nvim-mason)
Provides:       bundled(nvim-mason-lspconfig)
Provides:       bundled(nvim-lspconfig)
Provides:       bundled(nvim-treesitter)
Provides:       bundled(nvim-tree.lua)
Provides:       bundled(nvim-web-devicons)

%description nvim
The AvalonOS Neovim setup: theme, IDE layout, LSP and tree-sitter
configuration, with the plugins it uses bundled. lua-language-server,
marksman (avalonos-nvim-lsp, pinned) and bash-language-server (Fedora) are
installed; mason downloads nothing on its own.

%package hw
Summary:        AvalonOS install-time hardware setup (NVIDIA, simpledrm)
License:        Apache-2.0
Requires:       pciutils
Requires:       grubby

%description hw
hw-setup runs once from the installer: on machines with an NVIDIA GPU it
installs the RPM Fusion kernel module package, sets the nvidia-drm kernel
arguments and disables simpledrm; elsewhere it blocks the nvidia modules
and leaves simpledrm enabled as the fallback display. Also a udev rule
for the reference laptop's unused NVIDIA USB-C functions. Driver module
builds use a cache directory under /var, because the system temporary
directory does not allow programs to run from it, and Fedora 44 always
creates those build scratch files there. systemd drop-ins and a wrapper
used by hw-setup and by a manual rebuild apply that mapping.

%package docs
Summary:        AvalonOS user documentation
License:        Apache-2.0

%description docs
AvalonOS-Docs, an Obsidian vault (Markdown notes and a minimal
.obsidian config) installed read-only at /usr/share/avalonos/docs.
First-boot user creation copies it to ~/AvalonOS-Docs without
overwriting an existing folder.

%package tailwhip
Summary:        Make an AvalonOS test-harness user seed (hashed password)
License:        Apache-2.0
Requires:       bash
Requires:       /usr/bin/mkpasswd

%description tailwhip
tailwhip writes the avalonos-seed.conf file that automated tests put on a
disk labeled AVTESTSEED. It contains a yescrypt hash, never a plaintext
password, and never a root password. Installed with the desktop so QA can
prepare seed disks; only QA test builds (avalonos-testseed) read them, a
release system ignores them.

%package update-center
Summary:        AvalonOS Update Center: terminal UI for RPM and Flatpak updates
License:        Apache-2.0
Requires:       %{name}-branding = %{version}-%{release}
Requires:       %{name}-desktop-tools = %{version}-%{release}
Requires:       python3
Requires:       python3-textual
Requires:       python3-rich
Requires:       python3-dasbus
Requires:       python3-gobject-base
Requires:       dnf5daemon-server
Requires:       dnf5-plugins
Requires:       polkit
Requires:       alacritty
Requires:       flatpak
Requires:       /usr/bin/notify-send

%description update-center
A Textual terminal UI, opened in a floating Alacritty window, to review and
install updates: the RPM update list with security advisories and
multi-select, package details and change history, a full system update, manual
Flatpak updates, and a banner when a restart is needed (notification only;
it never restarts the machine). Updates go through dnf5daemon-server on the
system bus; a polkit rule asks members of wheel for the administrator
password on every transaction. Signature checking is never turned off.


%package cis
Summary:        AvalonOS CIS Workstation L2 hardening
License:        Apache-2.0
Requires:       %{name}-branding = %{version}-%{release}
Requires:       %{name}-greeter = %{version}-%{release}
Requires:       %{name}-firstboot = %{version}-%{release}
Requires:       audit
Requires:       aide
Requires:       cronie
Requires:       crontabs
Requires:       postfix
Requires:       systemd-journal-remote
Requires:       sequoia-sq
Requires:       fuse-overlayfs
Requires:       firewalld
Requires:       authselect
Requires:       crypto-policies-scripts
Requires:       pam
Requires:       libpwquality
Requires:       sudo
Requires:       systemd
Requires:       shadow-utils

%description cis
CIS Workstation Level 2 hardening for AvalonOS: the audit daemon, kernel
parameters, module blocks (D1-D4 and the T3 ten extras), PAM faillock and
pwquality, journald, crypto policy, core dumps, TMOUT, umask,
sudoers, AIDE, cron, postfix (loopback only, T6 mail to root),
fuse-overlayfs for Podman, and Bluetooth mask aliases (T2). Root and GRUB
passwords are set at first boot (avalonos-firstboot), not by this package.
SSH-server remains excluded.

%if %{with testseed}
%package testseed
Summary:        QA TEST BUILDS ONLY: create the first-boot user from a seed disk
License:        Apache-2.0
Requires:       %{name}-firstboot = %{version}-%{release}
Requires:       python3
Requires:       util-linux

%description testseed
QA TEST BUILDS ONLY; never in a release repo or on a release ISO. Before the
first-boot prompt, if the kernel argument avalonos.testseed=1 is set and a
disk labeled AVTESTSEED carries avalonos-seed.conf (a crypt(3) hash, written
by tailwhip), creates that user and skips the prompt. Nothing is seeded
without both.
%endif

%prep
%autosetup -n %{name}-%{version}
# Bundled plugin licence texts, renamed so they can sit side by side.
mkdir -p nvim-licenses
for d in overlay/usr/share/AvalonOS/nvim/pack/avalon/start/*; do
    for l in "$d"/LICENSE*; do
        cp -p "$l" "nvim-licenses/$(basename "$l").$(basename "$d")"
    done
done

%build
# Nothing to build: scripts and data only.

%install
cp -a overlay/. %{buildroot}/
# Bundled Neovim plugins: drop upstream developer files (CI scripts, git and
# editor dotfiles); nothing in them is used at runtime.
pack=%{buildroot}%{_datadir}/AvalonOS/nvim/pack/avalon/start
find "$pack" -mindepth 1 -name '.*' -prune -exec rm -rf {} +
find "$pack" -mindepth 2 -maxdepth 2 -type d -name scripts -prune -exec rm -rf {} +
mkdir -p %{buildroot}%{_sysconfdir}/systemd/user
ln -s /dev/null %{buildroot}%{_sysconfdir}/systemd/user/xdg-desktop-autostart.target
install -Dpm 0644 packaging/rpm/80-avalonos.preset %{buildroot}%{_presetdir}/80-avalonos.preset
install -Dpm 0755 scripts/tailwhip %{buildroot}%{_bindir}/tailwhip
%if %{with testseed}
install -Dpm 0755 testing/testseed/testseed-user %{buildroot}%{_libexecdir}/avalonos/testseed-user
install -Dpm 0644 testing/testseed/50-avalonos-testseed.conf \
    %{buildroot}%{_unitdir}/avalonos-firstboot-user.service.d/50-avalonos-testseed.conf
%endif
install -Dpm 0644 keys/%{avalonos_key} %{buildroot}%{_sysconfdir}/pki/rpm-gpg/%{avalonos_key}
# Enabled DNF repo: one baseurl prefix from %%{avalonos_repo_baseurl},
# gpgkey matches this build's packaged key (production or TEST).
install -d %{buildroot}%{_sysconfdir}/yum.repos.d
sed -e 's|@AVALONOS_REPO_BASEURL@|%{avalonos_repo_baseurl}|g' \
    -e 's|@AVALONOS_KEY@|%{avalonos_key}|g' \
    packaging/rpm/avalonos.repo.in \
    > %{buildroot}%{_sysconfdir}/yum.repos.d/avalonos.repo
chmod 0644 %{buildroot}%{_sysconfdir}/yum.repos.d/avalonos.repo
# Obsidian vault: read-only at /usr/share/avalonos/docs (dot files under
# .obsidian must be listed explicitly in %%files; rpm globs skip them).
install -d %{buildroot}%{_datadir}/avalonos/docs/.obsidian
cp -a docs/avalonos-docs-vault/. %{buildroot}%{_datadir}/avalonos/docs/

%check
# Session files (wayland-sessions) use DesktopNames, which
# desktop-file-validate does not know; only application entries are checked.
for f in %{buildroot}%{_datadir}/AvalonOS/xdg-data/applications/*.desktop \
         %{buildroot}%{_datadir}/applications/avalonos-update-center.desktop \
         %{buildroot}%{_sysconfdir}/xdg/avalonos/autostart/*.desktop; do
    desktop-file-validate "$f"
done

%post greeter
if getent passwd greetd >/dev/null; then
    usermod -aG video,input,render greetd || :
fi

%post session
%systemd_post avalonos-gpu-select.service

%preun session
%systemd_preun avalonos-gpu-select.service

%postun session
%systemd_postun avalonos-gpu-select.service

%post firstboot
%systemd_post avalonos-firstboot-user.service
%systemd_post avalonos-flathub-obsidian.service

%preun firstboot
%systemd_preun avalonos-firstboot-user.service
%systemd_preun avalonos-flathub-obsidian.service

%postun firstboot
%systemd_postun avalonos-firstboot-user.service
%systemd_postun avalonos-flathub-obsidian.service


%post cis
%systemd_post avalonos-aide-init.service
%systemd_post avalonos-audit-refresh.service
# P-I36-011: do not swallow cis-apply failures; log to the journal and
# /var/log/avalonos-cis.log. Still do not fail the RPM transaction
# (package layout must stay installed so an admin can repair).
if [ -x %{_libexecdir}/avalonos/cis-apply ]; then
    # P-I42-011: first redirect must not create a world-readable log.
    # umask 077 yields 0600; /var/log already exists (no mkdir here).
    ( umask 077
      if ! %{_libexecdir}/avalonos/cis-apply >>/var/log/avalonos-cis.log 2>&1; then
        echo "avalonos-cis: cis-apply failed; see /var/log/avalonos-cis.log and the journal" >&2
        logger -t avalonos-cis "cis-apply failed; see /var/log/avalonos-cis.log" || :
      fi
    )
fi
%tmpfiles_create %{_tmpfilesdir}/50-avalonos-cis.conf

%preun cis
%systemd_preun avalonos-aide-init.service
%systemd_preun avalonos-audit-refresh.service

%postun cis
%systemd_postun avalonos-aide-init.service
%systemd_postun avalonos-audit-refresh.service

%posttrans cis
if [ -x %{_libexecdir}/avalonos/cis-remove-legacy-banner ]; then
    %{_libexecdir}/avalonos/cis-remove-legacy-banner || \
        echo "avalonos-cis: legacy banner cleanup failed in posttrans" >&2
fi
# P-L21-011: refresh privileged-program audit rules after this package's
# transaction (new/removed setuid programs, or first install).
if [ -x %{_libexecdir}/avalonos/avalonos-audit-refresh ]; then
    %{_libexecdir}/avalonos/avalonos-audit-refresh || \
        echo "avalonos-cis: audit-refresh failed in posttrans" >&2
fi

%triggerin cis -- cronie, crontabs
# Restore package-owned cron permissions after either owning package is installed.
# M-1: cronie/crontabs reset the cron dir and /etc/crontab modes on update.
# cis-apply (idempotent) re-applies them via ensure_cron_perms. Log failures
# like %%post cis; do not fail the transaction.
if [ -x %{_libexecdir}/avalonos/cis-apply ]; then
    ( umask 077
      if ! %{_libexecdir}/avalonos/cis-apply >>/var/log/avalonos-cis.log 2>&1; then
        echo "avalonos-cis: cis-apply (cron trigger) failed; see /var/log/avalonos-cis.log" >&2
        logger -t avalonos-cis "cis-apply (cron trigger) failed; see /var/log/avalonos-cis.log" || :
      fi
    )
fi

# P-L21-011: re-run after any transaction that changes typical executable
# locations, so new setuid programs get audit rules on this boot.
%transfiletriggerin cis -- /usr/bin /usr/sbin /usr/libexec /bin /sbin /usr/lib /usr/lib64
if [ -x %{_libexecdir}/avalonos/avalonos-audit-refresh ]; then
    %{_libexecdir}/avalonos/avalonos-audit-refresh || \
        echo "avalonos-cis: audit-refresh failed in file trigger" >&2
fi


%files
%license LICENSE
# Public half of the AvalonOS RPM signing key of this build kind (fingerprint
# pinned in the kickstart; keys/PINNED-FINGERPRINTS, keys/TEST-KEY-FINGERPRINT).
%{_sysconfdir}/pki/rpm-gpg/%{avalonos_key}
%config(noreplace) %{_sysconfdir}/yum.repos.d/avalonos.repo


%files cis
%license LICENSE
%dir %{_libexecdir}/avalonos
%{_libexecdir}/avalonos/cis-apply
%{_libexecdir}/avalonos/cis-remove-legacy-banner
%{_libexecdir}/avalonos/avalonos-audit-refresh
%dir %{_datadir}/avalonos
%dir %{_datadir}/avalonos/cis
%{_datadir}/avalonos/cis/auditd.conf
%{_datadir}/avalonos/cis/faillock.conf
%{_datadir}/avalonos/cis/pwhistory.conf
%config(noreplace) %{_sysconfdir}/modprobe.d/avalonos-cis.conf
%config(noreplace) %{_sysconfdir}/modprobe.d/avalonos-cis-extra.conf
# T2: mask aliases (not config-noreplace: an upgrade remasks).
%{_sysconfdir}/systemd/system/bluetooth.service
%{_sysconfdir}/systemd/system/bluetooth.target
# Journal forwarding is masked even when a unit has indirect install links.
%{_sysconfdir}/systemd/system/systemd-journal-remote.service
%{_sysconfdir}/systemd/system/systemd-journal-remote.socket
%{_sysconfdir}/systemd/system/systemd-journal-upload.service
%config(noreplace) %{_sysconfdir}/sysctl.d/99-avalonos-cis.conf
%config(noreplace) %{_sysconfdir}/systemd/coredump.conf.d/50-avalonos-cis.conf
%config(noreplace) %{_sysconfdir}/systemd/journald.conf.d/50-avalonos-cis.conf
%config(noreplace) %{_sysconfdir}/profile.d/avalonos-tmout.sh
%config(noreplace) %{_sysconfdir}/profile.d/avalonos-umask.sh
%attr(0440,root,root) %config(noreplace) %{_sysconfdir}/sudoers.d/50-avalonos-cis
%config(noreplace) %{_sysconfdir}/security/limits.d/50-avalonos-cis.conf
%config(noreplace) %{_sysconfdir}/security/pwquality.conf.d/50-avalonos.conf
%config(noreplace) %{_sysconfdir}/containers/storage.conf.d/50-avalonos-cis.conf
%config(noreplace) %{_sysconfdir}/crypto-policies/policies/modules/NO-SSHCBC.pmod
%config(noreplace) %{_sysconfdir}/crypto-policies/policies/modules/NO-SSHWEAKCIPHERS.pmod
%config(noreplace) %{_sysconfdir}/crypto-policies/policies/modules/NO-SSHWEAKMACS.pmod
%config(noreplace) %{_sysconfdir}/crypto-policies/policies/modules/NO-WEAKMAC.pmod
%config(noreplace) %{_sysconfdir}/cron.d/aide
%config(noreplace) %{_sysconfdir}/aide.conf.d/50-avalonos-audit-tools.conf
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/01-initialize.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/10-perm-mod.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/10-delete.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/10-access.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/10-modules.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/10-export.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/10-time.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/10-system-locale.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/10-suid-execve.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/20-watches.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/30-privileged-fixed.rules
%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/99-finalize.rules
%{_tmpfilesdir}/50-avalonos-cis.conf
%{_unitdir}/avalonos-aide-init.service
%{_unitdir}/avalonos-audit-refresh.service
%ghost %dir %attr(0750,root,root) /run/faillock
%ghost %attr(0600,root,root) %{_localstatedir}/log/sudo.log

%files branding
%license LICENSE
%dir %{_datadir}/AvalonOS
%{_datadir}/AvalonOS/palette.css
%{_datadir}/AvalonOS/palette.env
%{_datadir}/AvalonOS/vconsole.palette
%{_datadir}/AvalonOS/wallpaper.png
%{_datadir}/AvalonOS/wallpaper.svg
%{_datadir}/AvalonOS/btop.conf
%{_datadir}/AvalonOS/btop.theme
%{_datadir}/AvalonOS/btop-themes/
%{_datadir}/color-schemes/AvalonOS.colors
%{_datadir}/qt6ct/colors/AvalonOS.conf
%{_datadir}/rofi/themes/AvalonOS.rasi

%files session
%license LICENSE
%{_bindir}/avalonos-session
%dir %{_libexecdir}/avalonos
%{_libexecdir}/avalonos/gpu-select
%{_libexecdir}/avalonos/kanshi
%{_userunitdir}/avalonos-kanshi.service
%dir %{_userunitdir}/niri.service.wants
%{_userunitdir}/niri.service.wants/avalonos-kanshi.service
%dir %{_datadir}/AvalonOS
%dir %{_datadir}/AvalonOS/kanshi
%{_datadir}/AvalonOS/kanshi/config
%dir %{_sysconfdir}/niri
%config(noreplace) %{_sysconfdir}/niri/config.kdl
%dir %{_sysconfdir}/xdg/avalonos
%dir %{_sysconfdir}/xdg/avalonos/xdg-desktop-portal
%config(noreplace) %{_sysconfdir}/xdg/avalonos/xdg-desktop-portal/niri-portals.conf
%{_sysconfdir}/systemd/user/xdg-desktop-autostart.target
%dir %{_userunitdir}/niri.service.d
%{_userunitdir}/niri.service.d/00-avalonos.conf
%{_userunitdir}/niri.service.d/10-avalonos-gpu.conf
%{_unitdir}/avalonos-gpu-select.service
%{_prefix}/lib/environment.d/50-avalonos-xdg.conf
%{_prefix}/lib/environment.d/60-avalonos-qt.conf
%{_datadir}/wayland-sessions/AvalonOS.desktop
%{_datadir}/AvalonOS/wayland-sessions/

%files greeter
%license LICENSE
%{_bindir}/avalonos-greeter
%{_bindir}/avalonos-console-setup
%config(noreplace) %{_sysconfdir}/greetd/avalonos.toml
%dir %{_unitdir}/greetd.service.d
%{_unitdir}/greetd.service.d/10-avalonos.conf
%{_sysctldir}/20-avalonos-console.conf

%files firstboot
%license LICENSE
%{_bindir}/avalonos-make-user
%dir %{_libexecdir}/avalonos
%{_libexecdir}/avalonos/flathub-obsidian
%{_unitdir}/avalonos-firstboot-user.service
%{_unitdir}/avalonos-flathub-obsidian.service
%{_presetdir}/80-avalonos.preset

%files desktop-tools
%license LICENSE
%dir %{_datadir}/AvalonOS
%{_bindir}/avalonos-launcher
%{_bindir}/avalonos-alacritty
%{_bindir}/avalonos-xwayland-satellite
%{_bindir}/avalonos-btop
%{_bindir}/avalonos-toggle
%{_datadir}/AvalonOS/hw-stats
%{_datadir}/AvalonOS/net-menu
%{_datadir}/AvalonOS/monitor-layout
%{_datadir}/AvalonOS/monitor-menu
%{_datadir}/AvalonOS/net-status
%{_datadir}/AvalonOS/niri-stack
%{_datadir}/AvalonOS/rofi-grouped
%{_datadir}/AvalonOS/rofi-modes/
%{_datadir}/AvalonOS/rofi.rasi

%files desktop-config
%license LICENSE
%dir %{_sysconfdir}/xdg/avalonos
%dir %{_datadir}/AvalonOS
%dir %{_sysconfdir}/xdg/avalonos/autostart
%config(noreplace) %{_sysconfdir}/xdg/avalonos/autostart/*.desktop
%dir %{_sysconfdir}/xdg/avalonos/dunst
%config(noreplace) %{_sysconfdir}/xdg/avalonos/dunst/dunstrc
%dir %{_sysconfdir}/xdg/avalonos/waybar
%config(noreplace) %{_sysconfdir}/xdg/avalonos/waybar/config.jsonc
%config(noreplace) %{_sysconfdir}/xdg/avalonos/waybar/style.css
%dir %{_sysconfdir}/xdg/alacritty
%config(noreplace) %{_sysconfdir}/xdg/alacritty/alacritty.toml
%dir %{_sysconfdir}/xdg/gtk-3.0
%config(noreplace) %{_sysconfdir}/xdg/gtk-3.0/settings.ini
%dir %{_sysconfdir}/gtk-4.0
%config(noreplace) %{_sysconfdir}/gtk-4.0/settings.ini
%config(noreplace) %{_sysconfdir}/xdg/kdeglobals
%config(noreplace) %{_sysconfdir}/xdg/mimeapps.list
%dir %{_sysconfdir}/xdg/qt6ct
%config(noreplace) %{_sysconfdir}/xdg/qt6ct/qt6ct.conf
%dir %{_sysconfdir}/xdg/rofi
%config(noreplace) %{_sysconfdir}/xdg/rofi/config.rasi
%dir %{_sysconfdir}/skel/.config
%config(noreplace) %{_sysconfdir}/skel/.config/qt6ct/
%config(noreplace) %{_sysconfdir}/skel/.config/rofi/
%{_datadir}/AvalonOS/xdg-data/

%post network
# H-1 / P-L29: NM-libreswan does not start pluto. Enable Fedora
# ipsec.service on a fresh install via the preset (and kickstart
# %%post). %%systemd_post only presets on first install, so an admin
# systemctl disable survives upgrades and reboots. Do not ship a
# tmpfiles wants link — it would recreate the enablement every boot.
if [ -f %{_unitdir}/ipsec.service ]; then
    %systemd_post ipsec.service
fi

%files network
%license LICENSE
%{_prefix}/lib/NetworkManager/conf.d/00-iwd.conf

%files firefox
%license LICENSE
# /etc/firefox is owned by firefox; only own the policies drop-in directory.
%dir %{_sysconfdir}/firefox/policies
%config(noreplace) %{_sysconfdir}/firefox/policies/policies.json

%files nvim
%license LICENSE
%dir %{_datadir}/AvalonOS
%license nvim-licenses/*
%dir %{_sysconfdir}/xdg/nvim
%config(noreplace) %{_sysconfdir}/xdg/nvim/init.lua
%config(noreplace) %{_sysconfdir}/profile.d/nvim-vi.sh
%{_datadir}/AvalonOS/nvim/
%dir %{_datadir}/nvim/site
# /usr/share/nvim/site/plugin is owned by fzf (in packages.inc).
%{_datadir}/nvim/site/plugin/avalonos.lua

%post hw
# Create the driver-build cache directories from the packaged tmpfiles
# snippet on first install and upgrades (rpmlint post-without-tmpfile-creation).
%tmpfiles_create %{_tmpfilesdir}/10-avalonos-akmods-tmpdir.conf

%files hw
%license LICENSE
%dir %{_libexecdir}/avalonos
%{_libexecdir}/avalonos/hw-setup
%{_libexecdir}/avalonos/akmods-tmpdir-setup
%{_libexecdir}/avalonos/akmods-run
%{_unitdir}/avalonos-akmods-tmpdir.service
%dir %{_unitdir}/akmods.service.d
%{_unitdir}/akmods.service.d/10-avalonos-tmpdir.conf
%dir %{_unitdir}/akmods@.service.d
%{_unitdir}/akmods@.service.d/10-avalonos-tmpdir.conf
%dir %{_unitdir}/akmods-shutdown.service.d
%{_unitdir}/akmods-shutdown.service.d/10-avalonos-tmpdir.conf
%{_tmpfilesdir}/10-avalonos-akmods-tmpdir.conf
# /var/cache/akmods is owned by akmods; only ghost the inner tmp dir
# (akmods does not own it). A helper may later tighten it to group
# "akmods" when that group exists; do not list that group here.
%ghost %dir %attr(1770,root,root) %{_localstatedir}/cache/akmods/tmp
%{_udevrulesdir}/99-avalonos-nvidia-unused.rules

%files docs
%license LICENSE
%dir %{_datadir}/avalonos
%dir %{_datadir}/avalonos/docs
%dir %{_datadir}/avalonos/docs/.obsidian
%{_datadir}/avalonos/docs/.obsidian/*
%{_datadir}/avalonos/docs/*.md

%files tailwhip
%license LICENSE
%{_bindir}/tailwhip

%files update-center
%license LICENSE
%{_bindir}/avalonos-update-center
%{_bindir}/avalonos-update-center-launch
%{_datadir}/avalonos-update-center/
%dir %{_libexecdir}/avalonos
%{_libexecdir}/avalonos/update-center-notify
%{_userunitdir}/avalonos-update-center-notify.service
%dir %{_userunitdir}/niri.service.wants
%{_userunitdir}/niri.service.wants/avalonos-update-center-notify.service
%{_datadir}/applications/avalonos-update-center.desktop
%{_datadir}/polkit-1/rules.d/50-avalonos-update-center.rules
%{_datadir}/dnf5/libdnf.conf.d/50-avalonos-update-center.conf

%if %{with testseed}
%files testseed
%license LICENSE
%dir %{_libexecdir}/avalonos
%{_libexecdir}/avalonos/testseed-user
%dir %{_unitdir}/avalonos-firstboot-user.service.d
%{_unitdir}/avalonos-firstboot-user.service.d/50-avalonos-testseed.conf
%endif

%changelog
* Wed Dec 02 2026 AvalonOS <avalonos@localhost> - 0.2.0-4
- H-1: avalonos-greeter no longer passes --greeting with --issue (tuigreet
  0.9.1-7 rejects both); the CIS /etc/issue banner is kept; add
  greeter-args-gate against Fedora 44 tuigreet
- H-2: fix the niri config.kdl focus-ring syntax (off;); add
  niri-validate-gate with the Fedora 44 niri package
- M-1: authselect without-nullok; cron.d/daily/hourly/monthly/weekly 0700
  and /etc/crontab 0600 (re-applied by a cronie/crontabs trigger); AIDE
  audit tools in /etc/aide.conf; root minimum password age 1; pwquality
  values mirrored in /etc/security/pwquality.conf; TMOUT as typeset -xr;
  ForwardToSyslog=no in /etc/systemd/journald.conf; faillock watch on
  /var/run/faillock
- M-2/M-4: run-gates aggregate exits non-zero on any failed gate;
  auditd-conf-gate reports a container parse-only result as PARSE-ONLY
  (rc 3) unless --allow-parse-only; gate container deps include audit and
  procps-ng
- L-1: avalonos-flathub-obsidian.service is Type=exec so the network
  install no longer holds boot
- P-M3-011: the gitleaks datastream allowlist is regex-only; the allowlist
  test plants synthetic tokens in the datastream path
- Master Chief 2026-12-02 8:06 PM CT: drop the CIS login banner. avalonos-cis no longer installs /etc/issue, /etc/issue.net or /etc/motd banner text (cis-install-banner, banner.txt and the /etc/issue file trigger removed); avalonos-greeter returns to --greeting 'AvalonOS'; the banner rules are excluded in the avalonos-scap-l2 tailoring (0.1.0-3)

- Clean up exact legacy banner matches in %%posttrans; because 0.2.0-4 is
  unchanged, use dnf install --replacepkgs or dnf reinstall to run it.

* Tue Dec 01 2026 AvalonOS <avalonos@localhost> - 0.2.0-3
- Require cracklib-dicts for avalonos-firstboot; add a pwquality dictionary
  install gate with weak dependencies off that rejects a missing dictionary
  and accepts a 14-character GRUB-style password when it is present
- Set auditd action_mail_acct to root because Fedora 44 rejects root@localhost;
  add an auditd.conf validation gate
- Rename the sysctl drop-in to /etc/sysctl.d/99-avalonos-cis.conf so
  fs.suid_dumpable=0 and rp_filter=1 override Fedora 50-coredump.conf and
  50-default.conf
- Mask systemd-journal-remote and journal-upload units
- Accept Fedora 44 built-in CAN (CONFIG_CAN=y) when blacklist and install
  /bin/false directives are present and CAN is not loaded as a loadable
  module (accepted by Master Chief, 2026-12-01 8:01 PM CT)

* Tue Dec 01 2026 AvalonOS <avalonos@localhost> - 0.2.0-2
- Fix directory ownership: avalonos-cis no longer owns /etc/audit or
  /etc/audit/rules.d; scap-l2 no longer owns Fedora SCAP XML directories;
  hw tmpfiles no longer creates /var/cache/akmods
- Add rpm-install-gate
- P-L22-011: audit-refresh uses print0 and skips odd names; include P-I38
  through P-I42, btop SC1007, and ctrlc C2 EOF handling
- Document first boot: GRUB minimum length 14, root remains 8, and retain
  the root password if GRUB setup fails

* Sun Nov 29 2026 AvalonOS <avalonos@localhost> - 0.2.0-1
- New product version 0.2.0
- CIS Workstation L2: avalonos-cis subpackage (auditd, sysctl, PAM, banners,
  AIDE, Bluetooth mask aliases, first-boot root and GRUB password prompts).
  avalonos-scap-l2 0.1.0-1 and openscap-scanner ship on the ISO; the meta
  package does not Require avalonos-scap-l2 (it is installed in the
  kickstart post from the ISO repo)
- lsblk disk picker and erase-all parse KEY="value" pairs so an empty TRAN
  (virtio-scsi) no longer skips a writable disk
- Monitor menu: thin 2px accent border from palette.env, kanshi helper text
  removed, niri focus-ring off for AvalonOS-mon so the border is not stacked
- Waybar popups toggle a single instance (shared avalonos-toggle helper:
  volume/pavucontrol-qt, hw-stats, btop, net-menu, monitor-menu)
- Waybar volume and brightness scroll: up raises, down lowers (reverse-scroll
  flags removed)
- Install layout is XFS for /boot and every LV; /boot/efi stays vfat; xfsprogs
  is in the installed package set
- P-L16: strip controls from Update Center progress and errors; literal
  markup on the beyond-selection notice
- P-L17: transaction preview body scrolls; Continue/Cancel stay docked
- P-L18: /dev/shm fstab rewrite keeps 0644, fails on grep/printf errors, and
  replaces indented entries
- P-I30: launcher refuses a missing XDG_RUNTIME_DIR, caps lock retries, sleeps
  on rmdir failure
- P-I31: akmods-tmpdir-setup uses chown -h
- P-I32: obsolete packages are matched on (name, arch)
- P-I33: nvim-parsers changelog tidy (repro notes under 0.1.0-3 only); sha256
  list verified in the parsers prep section; Python grammar pinned by commit.
  nvim-lsp stays 0.1.0-2; nvim-parsers is 0.1.0-4 (commit 293fdc02 / v0.25.0,
  sha256-verified sources; python.so build-id changed with identical sources)

* Fri Nov 27 2026 AvalonOS <avalonos@localhost> - 0.1.1-2
- nvim-parsers is 0.1.0-3 (reproducible rebuild); nvim-lsp stays 0.1.0-2
- New product version 0.1.1, rebased on released 0.1.0-9 (r8 / tree 608cfda6)
- Ship Fedora kanshi (packages.inc + session Requires); start it with
  avalonos-kanshi.service under niri.service, not Fedora's kanshi.service
- GTK3 monitor menu (same toolkit as net-menu) plus monitor-layout helper;
  waybar custom/monitors and Super+P; nwg-displays is not shipped
- Cleanup: rpmlint spelling (flathub, md, libreswan) and explicit-lib
  dependency (libreswan); known-networks parser (P-L32); skip gcc probe
  when gcc is missing (P-I41); EAP kind classification (P-L33) and
  connect_libreswan kind re-check (P-I43); test gaps (P-I44); dead EAP
  code (P-I45); gpu=sw inherits LIBGL_ALWAYS_SOFTWARE for niri-spawned
  clients (QA L-1); treat stopped iwd as fail-closed without D-Bus
  activation (QA L-2)
- Low-fix round (QA update-center-on-r11-d / port-0.1.1-r12): monitor menu
  closes on focus loss and paints its own window background (title was
  hidden by niri's focus border); Braille font for btop (gnu-free-mono-fonts,
  desktop-tools Requires + packages.inc) and Font Awesome glyphs for the
  waybar updates and monitors icons; launcher single-instance lock; Update
  Center refresh expires the cached metadata, so changes made outside it
  show up, and obsoleted packages are labelled and confirmed; restart
  notification uses the dunst "default" action (no dmenu); rofi sorts
  with fzf so "update center" ranks Update Center first
- nvim-lsp and nvim-parsers stay 0.1.0-2

* Sun Nov 22 2026 AvalonOS <avalonos@localhost> - 0.1.0-9
- Post-0.1.0-8 batch: bluetooth.service disabled by default; bluez and
  blueman stay installed (AOS-SEC-09)
- Unowned-byte checker: GPT-start alias slots 64/80 exempted when they
  match the corresponding offset view (64 vs 16, 80 vs 32), allowing
  only PVD volume-space size (bytes 80-87) to differ (P-L16 / R9-B1).
  Partition-offset views may differ and still validate (P-I21). S0
  owned-extent payloads remain out of scope. xorriso calls are bounded
  by timeout and a hang is FAIL (P-I23). U7 may skip only when the
  xorriso version is successfully parsed and is older than 1.5.8
  (P-I22)
- net-menu: match Wi-Fi profiles by SSID via per-UUID queries that work
  on nmcli 1.56.1 (QA-L2 / P-I20); always add a fresh profile on the
  password path (P-L20) and forget iwd's stored PSK for that SSID before
  activation (QA-L3); menu-created profile ownership is a UUID registry,
  not a name prefix (P-I24); PSK validation, stale tempfile cleanup,
  delete a profile created on failure (P-I19). Secrets still never on
  argv; 0600 passwd-file on connection up under $XDG_RUNTIME_DIR
- net-menu IPsec VPN (NetworkManager-libreswan): configure, connect and
  disconnect for pre-shared key, certificate (NSS nickname) and IKEv2
  EAP (username and password). Secrets use the same passwd-file path
- First boot: Fedora flatpak RPM is on the ISO; when the network is up,
  add Flathub and install md.obsidian.Obsidian without blocking greetd.
  Offline installs get Obsidian later (ADR 0021)
- Installer guard: no AVALONOS_INSTGUARD_ROOT hook; missing /proc/cmdline
  fails closed (P-L18)
- gitleaks allowlist regexTarget = line (P-I18); public Fedora
  fingerprint allowlist is the exact fully anchored line forms only
  (P-L22)
- P-L9 accepted (no change); nvim-lsp/parsers stay 0.1.0-2 (P-I17)
- Alacritty is started through avalonos-alacritty. When gpu-select
  wrote MESA_LOADER_DRIVER_OVERRIDE=kms_swrast in /run/avalonos/gpu.env
  (no-3D), the wrapper sets LIBGL_ALWAYS_SOFTWARE=1 for that Alacritty
  process and what it launches, and never passes the Mesa loader override to the client
  (QA 0.1.0-9 r4 B-1: kms_swrast SIGSEGVs Wayland clients on virtio-gpu
  2D). The override stays on niri.service via EnvironmentFile; niri
  config unsets it for spawned processes. Journal logging is
  best-effort: if systemd-cat or journald is down, Alacritty still
  starts (L-1 / P-L26). Hardware GL and virtio-gpu 3D (virgl) get
  neither the override nor LIBGL_ALWAYS_SOFTWARE. Display-only
  adapters still cannot start niri; use a virtio GPU (2D or 3D).
  Live confirmation of the 2D / gpu=sw path is pending QA re-test
- ipsec.service is enabled on a fresh install (preset, kickstart,
  tmpfiles.d wants symlink, avalonos-network %%post). NM-libreswan
  does not start pluto (QA H-1)
- net-menu: parse SSIDs with nmcli -e no (M-1); qualify iwd forget
  by type and fail closed (M-2); certificate IPsec sets
  leftid=%%fromcert plus leftmodecfgclient=yes and narrowing=yes (M-3)

- r6: IPsec road-warrior proposes leftsubnet=0.0.0.0/0 so TSi can
  cover a pool VIP (R5-M3); certificate auth sets rightca=%%same
  (R5-V3a). narrowing=yes still allows the gateway to shrink
  selectors (P-I38: no full-tunnel/kill-switch guarantee)
- r6: Alacritty probes that the journal stdout socket accepts a
  connection before exec'ing systemd-cat (R5-J1). niri starts
  xwayland-satellite through avalonos-xwayland-satellite (R5-X1).
  ipsec.service uses %%systemd_post on first install; the tmpfiles
  wants link is gone so an admin disable persists (P-L29)

* Sat Nov 21 2026 AvalonOS <avalonos@localhost> - 0.1.0-8
- Post-release Low batch on the 0.1.0-7 tree: ISO unowned-byte volume-descriptor
  exemption is layout-derived (P-L16); U7 requires a PVD at LBA 80 or SKIP (P-L17);
  mid-file zlib carving covers the whole --gaps window (P-I16); verify-iso prints
  unowned summary lines on success (QA-L1); docs for --quick ESP coverage (P-I15),
  squashfs-via-zlib reporting (QA-L2), LSP binary pins (P-L9), plugin full commits
  (AOS-SEC-16), and bluetooth.service as an accepted residual (AOS-SEC-09)
- Runtime: installer guard parses quoted/Anaconda cmdline tokens and refuses
  repo/addrepo/noverifyssl/method, fail-closed without python3 (P-L10); missing
  packages.inc entries abort the install (P-L3); first-boot password policy
  (P-L5); net-menu uses nmcli passwd-file on connection up, never on
  device wifi connect (AOS-SEC-10, R8-B1); PSK tempfile cleanup starts
  immediately after mkstemp (P-L19); no /tmp pidfile fallback
  (AOS-SEC-11); session login-shell re-exec quoting (AOS-SEC-12)
- Docs: Alacritty does not launch in a virtual machine (known limitation;
  not investigated or changed in code)
- gitleaks: allow only anchored treesitter revision lines (AOS-SEC-13)

* Sun Nov 15 2026 AvalonOS <avalonos@localhost> - 0.1.0-7
- Console font ter-i32n (CP437 glyph order) instead of ter-v32n: box lines
  of the greeter and the first-boot TUI no longer turn into accented letters
  after the UEFI framebuffer handover (QA r6 FAIL 2); avalonos-console-setup
  waits for pending device events and has no other-order font fallback;
  avalonos-make-user prints ASCII instead of en dash / ellipsis
- Docs: key-isolation hardening against hidden keys (Code Security P-L12,
  decision 2026-11-14 17:43 CT)

* Sat Nov 14 2026 AvalonOS <avalonos@localhost> - 0.1.0-6
- QA test builds (--with testseed) ship and trust only the separate TEST
  signing key (RPM-GPG-KEY-avalonos-test); releases only the production key
  (Code Security P-L11, decision 2026-11-14 16:15 CT)

* Sat Nov 14 2026 AvalonOS <avalonos@localhost> - 0.1.0-5
- session: the display-only gate re-checks the live GPU state with
  gpu-select --check (render-only devices without outputs do not count; a
  GPU bound after boot asks for a reboot)
- firstboot: useradd and the marker are inside the rollback; signals are
  ignored before anything else; an interrupted upgrade retries; a name taken
  meanwhile (useradd exit 9) is never removed

* Sat Nov 14 2026 AvalonOS <avalonos@localhost> - 0.1.0-4
- session/gpu-select: a display-only adapter (QEMU -vga std/bochs-drm,
  simpledrm, hyperv_drm, BMC VGA) has no render node, so niri cannot draw:
  render on another KMS GPU via /run/avalonos/niri-gpu.kdl when there is one,
  otherwise show a console message instead of a blank screen (QA 2026-11-14
  HIGH); needs niri >= 26.04 (optional include)
- firstboot: Ctrl-C, Ctrl-D and Ctrl-Z no longer kill the user screen;
  the unit restarts on failure (QA 2026-11-14 MEDIUM)

* Sat Nov 14 2026 AvalonOS <avalonos@localhost> - 0.1.0-3
- Test seed out of release builds: avalonos-make-user no longer reads seed
  disks; QA test builds (--with testseed) add avalonos-testseed (decision
  2026-11-14 11:31 CT)
- Meta-package requires avalonos-tailwhip (decision 2026-11-14 11:30 CT)
- hw: on UEFI an unreadable Secure Boot state counts as unknown and fails
  closed (Code Security P-L7)

* Sat Nov 14 2026 AvalonOS <avalonos@localhost> - 0.1.0-2
- Drop the Firefox theme add-on and its prefs (decision 2026-11-14 10:30 CT)
- Package the AvalonOS RPM signing public key; RPMs and repo metadata are signed
- nvim: no mason auto-install; require pinned avalonos-nvim-lsp and Fedora
  bash-language-server (Code Security P-M2)
- hw: Secure Boot on: blacklist nouveau only if nvidia.ko is signed by a
  trusted key (Code Security P-M4)

* Sat Nov 14 2026 AvalonOS <avalonos@localhost> - 0.1.0-1
- First RPM packaging of the AvalonOS overlay (port of the Sep 13 ISO onto 02b02d3)
