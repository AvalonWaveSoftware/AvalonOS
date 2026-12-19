Name:           avalonos-autotyper
Version:        0.4.6
Release:        1%{?dist}
Summary:        AvalonOS clipboard auto typer
License:        Apache-2.0 AND (MIT OR Apache-2.0) AND (Apache-2.0 OR MIT)
URL:            https://github.com/AvalonWaveSoftware/AvalonOS
Source0:        avalonos-%{version}.tar.gz
# Reproducible binaries (QA I-1): rustc puts the absolute build directory into
# symbol hashes and panic paths, so the payload depended on the rpmbuild top
# directory. Map it to a fixed prefix. The remapped sources are no longer
# where debugedit looks, so the (never shipped) -debugsource subpackage is off.
%global build_rustflags %{build_rustflags} --remap-path-prefix=%%{_builddir}=/builddir/build/BUILD
%undefine _debugsource_packages
BuildRequires:  cargo-rpm-macros >= 24
BuildRequires:  crate(libc/default) >= 0.2
BuildRequires:  crate(zeroize/default) >= 1
BuildRequires:  systemd-rpm-macros
Requires:       wl-clipboard
Requires:       systemd
Requires:       systemd-udev

%description
A clipboard auto typer for the AvalonOS desktop. While its systemd user
service runs (started and stopped from waybar), Ctrl+1 types the last copied
text through a virtual keyboard, which is useful in virtual machine
consoles. The typer keeps its own copy for 30 seconds, then wipes it from
memory; it never changes the system clipboard and never logs the text.
A root system service owns the virtual keyboard device and types only while
the requesting user's own logind display session is active, unlocked and
graphical on seat0 (never for root, a greeter, a console or an ssh session).
Seat users are not granted direct access to that device.

%prep
%autosetup -n avalonos-%{version}
cd autotyper
%cargo_prep

%build
cd autotyper
%cargo_build

%install
cd autotyper
# Binary only: %%cargo_install would also ship the crate sources (lib target).
install -Dpm0755 target/rpm/avalonos-autotyper %{buildroot}%{_bindir}/avalonos-autotyper
install -Dpm0644 data/avalonos-autotyper.service %{buildroot}%{_userunitdir}/avalonos-autotyper.service
install -Dpm0644 data/avalonos-autotyper-inject.service %{buildroot}%{_unitdir}/avalonos-autotyper-inject.service
install -Dpm0644 data/70-avalonos-autotyper.rules %{buildroot}%{_udevrulesdir}/70-avalonos-autotyper.rules
install -Dpm0755 data/autotyper-toggle %{buildroot}%{_libexecdir}/avalonos/autotyper-toggle

%check
cd autotyper
%cargo_test

%post
%systemd_post avalonos-autotyper-inject.service
# Reload the static-node rule only when udev is running (not in a chroot).
# The rule does not grant uaccess.
if [ -S /run/udev/control ]; then
    udevadm control --reload || :
    udevadm trigger --subsystem-match=misc --sysname-match=uinput || :
fi

%preun
%systemd_preun avalonos-autotyper-inject.service

%postun
%systemd_postun_with_restart avalonos-autotyper-inject.service

%files
%license LICENSE
%dir %{_libexecdir}/avalonos
%{_bindir}/avalonos-autotyper
%{_userunitdir}/avalonos-autotyper.service
%{_unitdir}/avalonos-autotyper-inject.service
%{_udevrulesdir}/70-avalonos-autotyper.rules
%{_libexecdir}/avalonos/autotyper-toggle

%changelog
* Fri Dec 18 2026 AvalonOS <avalonos@localhost> - 0.4.6-1
- Version follows the AvalonOS 0.4.6 hotfix suite; no program changes.

* Sun Dec 13 2026 AvalonOS <avalonos@localhost> - 0.4.5-1
- Software Center opt-in automatic updates: Off, Security only, or All;
  polkit auth_admin authorization and no automatic reboots.
- Add automatic-run guard and release-URL gate.
- Include 0.4.0 fix batch: QA-H1 scan, QA-M1, P-L57..62,
  QA-L1..L3, and P-I109/111/112.

* Fri Dec 11 2026 AvalonOS <avalonos@localhost> - 0.4.0-1
- Update the AvalonOS suite to 0.4.0.

* Sun Dec 06 2026 AvalonOS <avalonos@localhost> - 0.3.2-3
- Rebuilt with the suite at 0.3.2-3; no change.

* Sun Dec 06 2026 AvalonOS <avalonos@localhost> - 0.3.2-2
- Rebuilt with the suite at 0.3.2-2; no change.

* Sun Dec 06 2026 AvalonOS <avalonos@localhost> - 0.3.2-1
- Version follows the AvalonOS 0.3.2 suite.

* Sat Dec 05 2026 AvalonOS <avalonos@localhost> - 0.3.1-1
- Wait until no Ctrl/Shift/Alt/Super key is physically held before typing
  (EVIOCGKEY; up to 4 s, reply HELD and a notification otherwise) and abort
  if one is pressed mid-run. The inject unit gains DeviceAllow=char-input r.
- Text normalization (CRLF, trailing newline never Enter, browser
  punctuation), Caps Lock handling, 10 ms key pacing, uinput device kept
  for the life of the service.

* Thu Dec 03 2026 AvalonOS <avalonos@localhost> - 0.3.0-1
- QA H-2: the inject unit no longer bind-mounts /run/dbus/system_bus_socket.
  SELinux (enforcing) denies init_t mounton system_dbusd_var_run_t, so the
  unit failed with 226/NAMESPACE and Ctrl+1 never worked. ProtectSystem=strict
  already leaves the bus socket reachable read-only; no SELinux policy added.
- QA M-3: before every key press (including Shift) the typist checks the
  kernel's active VT against the session's VTNr as well as logind, so a VT
  switch stops typing before logind notices it.
- Code Security P-L32: at most 2 connections per uid, 2 of the 8 slots kept
  for the active seat0 user, cheap logind file checks before any bus call,
  libsystemd loaded once.
- QA L-9: StartLimitIntervalSec/StartLimitBurst moved to [Unit].
- Code Security P-M6: authorize by the peer's uid through logind's display
  session (sd_uid_get_display), not by the peer pid's session (the user daemon
  has none, so every run was refused). The sd_bus_path_encode binding is
  fixed (int return, char ** result, freed). The session id is re-checked on
  every key. Root, greeter, tty, ssh, other seat, inactive and locked
  sessions are refused. SO_PEERPIDFD binds the peer pid when available.
- P-L28: 2 s request deadline, immediate refusal of oversize input, at most
  8 concurrent connections, one typing run at a time.
- P-L29: inject unit sandbox (empty CapabilityBoundingSet, SystemCallFilter
  @system-service, native architecture, PrivateNetwork, PrivateIPC,
  ProtectKernelLogs/Clock/Hostname, RestrictNamespaces, RestrictSUIDSGID).
  The AVALONOS_AUTOTYPER_TEST_* hooks are behind the test-hooks cargo
  feature and are not in the shipped binary.
- QA P-M5 / M-1 / P-L25: drop the uaccess udev rule so /dev/uinput stays
  root-only. A hardened system service types only for the active, unlocked
  seat0 session (checks before the run and between keystrokes), caps a run
  at 4 KiB, and aborts on lock or session change. The %%post udev trigger
  is a chroot-safe reload of the static-node rule only (no uaccess).
- QA I-1: rustc maps the build directory to a fixed prefix
  (--remap-path-prefix), so the binary does not depend on the rpmbuild top dir.
- QA L-1: the user service keeps BindsTo=niri.service, so capture stops
  when the compositor exits.
- Initial package (Master Chief 2026-12-03 9:44/9:45 PM CT)
