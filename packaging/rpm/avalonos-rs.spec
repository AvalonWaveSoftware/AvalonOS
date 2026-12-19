# Fedora 44 rust/cargo 1.100.0; use the packaged registry, never a vendor tree.
Name:           avalonos-rs
Version:        0.4.6
Release:        1%{?dist}
Summary:        AvalonOS Rust desktop and first-boot programs
URL:            https://github.com/AvalonWaveSoftware/AvalonOS
License:        Apache-2.0 AND MIT AND (Apache-2.0 WITH LLVM-exception) AND BSL-1.0 AND Unicode-3.0 AND Unicode-DFS-2016 AND (MIT OR Unlicense) AND Zlib
Source0:        avalonos-rs-%{version}.tar.gz
# The product and its Fedora build are currently targeted at x86_64.
ExclusiveArch:  x86_64
# Reproducible binaries (QA I-1): rustc puts the absolute build directory into
# symbol hashes and panic paths, so the payload depended on the rpmbuild top
# directory. Map it to a fixed prefix. The remapped sources are no longer
# where debugedit looks, so the (never shipped) -debugsource subpackage is off.
%global build_rustflags %{build_rustflags} --remap-path-prefix=%%{_builddir}=/builddir/build/BUILD
%undefine _debugsource_packages
BuildRequires:  cargo-rpm-macros >= 28.5
BuildRequires:  rust
BuildRequires:  cargo
BuildRequires:  rust-sha2-devel
BuildRequires:  rust-hex-devel
BuildRequires:  rust-unicode-normalization-devel
BuildRequires:  rust-zbus_polkit-devel
BuildRequires:  rust-pam-devel
BuildRequires:  rust-ipnet-devel
BuildRequires:  rust-zeroize-devel
BuildRequires:  rust-const-oid-devel
BuildRequires:  pam-devel
BuildRequires:  gtk4-devel
# %%check only: update-center tests run a fake dnf5daemon on a private session bus.
BuildRequires:  dbus-daemon
BuildRequires:  python3-gobject-base
# %%check only: update-center sanitize_rich tests compare against rich.text.Text.
BuildRequires:  python3-rich
BuildRequires:  systemd-rpm-macros
# GTK4 loads libGLESv2 at run time through libepoxy (dlopen), so rpm cannot
# generate this dependency; without it avalonos-net-menu and
# avalonos-monitor-menu abort at launch on a system with weak deps off.
Requires:       libglvnd-gles%{?_isa}
Requires:       dnf5-plugin-automatic
%{?systemd_requires}

%description
Rust programs used by AvalonOS desktop tools, first boot and Update Center.

%generate_buildrequires
cd rust
%cargo_generate_buildrequires

%prep
%autosetup
# Source0 = rust/ workspace plus the read-only test fixtures/overlay files its
# tests read through ../../ paths; build in rust/.
cd rust
%cargo_prep

%build
cd rust
# Use Cargo directly: the parameterized %%cargo_build macro does not accept
# Cargo long options. Keep its common options and rpm profile for target/rpm.
%{__cargo} build %{__cargo_common_opts} --profile rpm --workspace --bins
%{cargo_license_summary}
# The macro prints the absolute build directory of each workspace crate as
# "( OR tmp OR dir OR crate)" (it turns the slashes into " OR "), so the file
# would differ between rpmbuild top directories. Drop that suffix, sort in the C
# locale, and fail if any build path remains.
set -o pipefail
%{cargo_license} | sed -E 's/ \( OR [^)]*\)$//' | LC_ALL=C sort > LICENSE.dependencies
if grep -q '( OR ' LICENSE.dependencies; then echo 'LICENSE.dependencies still contains a build path' >&2; exit 1; fi

%install
install -Dpm 0755 rust/target/rpm/avalonos-monitor-menu %{buildroot}%{_libexecdir}/avalonos/avalonos-monitor-menu
install -Dpm 0755 rust/target/rpm/avalonos-net-menu %{buildroot}%{_libexecdir}/avalonos/avalonos-net-menu
install -Dpm 0755 rust/target/rpm/avalonos-make-user %{buildroot}%{_bindir}/avalonos-make-user
install -Dpm 0755 rust/target/rpm/avalonos-software-center %{buildroot}%{_bindir}/avalonos-software-center
ln -s avalonos-software-center %{buildroot}%{_bindir}/avalonos-update-center
for bin in sc-apps sc-docs sc-update-all sc-update-list sc-autoupdate autoupdate-run sc-source sc-core-source dnf-config-scan \
    boot-baseline hardening-verify hardening-recovery avalonos-polkit-agent avalonos-polkit-prompt; do
    install -Dpm 0755 "rust/target/rpm/$bin" "%{buildroot}%{_libexecdir}/avalonos/$bin"
done
install -d %{buildroot}%{_tmpfilesdir}
printf 'd /run/avalonos-autoupdate 0755 root root -\n' > %{buildroot}%{_tmpfilesdir}/avalonos-autoupdate.conf
install -Dpm 0644 rust/sc-helper/data/systemd/avalonos-autoupdate.service %{buildroot}%{_unitdir}/avalonos-autoupdate.service
install -Dpm 0644 rust/sc-helper/data/systemd/avalonos-autoupdate.timer %{buildroot}%{_unitdir}/avalonos-autoupdate.timer
install -Dpm 0644 rust/sc-helper/data/systemd/dnf5-automatic.service.d/50-avalonos.conf %{buildroot}%{_unitdir}/dnf5-automatic.service.d/50-avalonos.conf
install -Dpm 0644 rust/sc-helper/data/systemd/dnf-automatic.service.d/50-avalonos.conf %{buildroot}%{_unitdir}/dnf-automatic.service.d/50-avalonos.conf
install -Dpm 0644 rust/sc-helper/data/autoupdate/security.conf %{buildroot}%{_datadir}/avalonos/autoupdate/security.conf
install -Dpm 0644 rust/sc-helper/data/autoupdate/all.conf %{buildroot}%{_datadir}/avalonos/autoupdate/all.conf
install -Dpm 0644 rust/sc-helper/data/autoupdate/50-avalonos.conf %{buildroot}%{_datadir}/dnf5/dnf5-plugins/automatic.conf.d/50-avalonos.conf
install -d %{buildroot}%{_sysconfdir}/dnf/automatic.conf.d
ln -s /usr/share/avalonos/autoupdate/security.conf %{buildroot}%{_sysconfdir}/dnf/automatic.conf.d/50-avalonos-autoupdate.conf
install -d %{buildroot}%{_presetdir}
cat > %{buildroot}%{_presetdir}/80-avalonos-autoupdate.preset <<'EOF'
disable avalonos-autoupdate.timer
disable dnf5-automatic.timer
disable dnf-automatic.timer
EOF
chmod 0644 %{buildroot}%{_presetdir}/80-avalonos-autoupdate.preset

%post
%systemd_post avalonos-autoupdate.timer
%tmpfiles_create %{_tmpfilesdir}/avalonos-autoupdate.conf

%preun
%systemd_preun avalonos-autoupdate.timer

%postun
%systemd_postun avalonos-autoupdate.timer

%check
cd rust
# test-hooks is not passed to %%build. The installed binary is already copied
# from that build. %%check uses the rpm profile, which is not the debug harness,
# so the feature is enabled only here.
%cargo_test -f software-center/test-hooks

%files
%license rust/LICENSE.dependencies
%dir %{_libexecdir}/avalonos
%{_libexecdir}/avalonos/avalonos-monitor-menu
%{_libexecdir}/avalonos/avalonos-net-menu
%{_bindir}/avalonos-make-user
%{_bindir}/avalonos-software-center
%{_bindir}/avalonos-update-center
%{_libexecdir}/avalonos/sc-apps
%{_libexecdir}/avalonos/sc-docs
%{_libexecdir}/avalonos/sc-update-all
%{_libexecdir}/avalonos/sc-update-list
%{_libexecdir}/avalonos/sc-autoupdate
%{_libexecdir}/avalonos/autoupdate-run
%{_libexecdir}/avalonos/sc-source
%{_libexecdir}/avalonos/sc-core-source
%{_libexecdir}/avalonos/dnf-config-scan
%{_libexecdir}/avalonos/boot-baseline
%{_libexecdir}/avalonos/hardening-verify
%{_libexecdir}/avalonos/hardening-recovery
%{_libexecdir}/avalonos/avalonos-polkit-agent
%{_libexecdir}/avalonos/avalonos-polkit-prompt
%{_unitdir}/avalonos-autoupdate.service
%{_unitdir}/avalonos-autoupdate.timer
%dir %{_unitdir}/dnf5-automatic.service.d
%{_unitdir}/dnf5-automatic.service.d/50-avalonos.conf
%dir %{_unitdir}/dnf-automatic.service.d
%{_unitdir}/dnf-automatic.service.d/50-avalonos.conf
%{_tmpfilesdir}/avalonos-autoupdate.conf
%ghost %dir %attr(0755,root,root) /run/avalonos-autoupdate
%{_presetdir}/80-avalonos-autoupdate.preset
%dir %{_datadir}/avalonos
%dir %{_datadir}/avalonos/autoupdate
%{_datadir}/avalonos/autoupdate/security.conf
%{_datadir}/avalonos/autoupdate/all.conf
%{_datadir}/dnf5/dnf5-plugins/automatic.conf.d/50-avalonos.conf
# %%verify(not link) allows either valid symlink target (security.conf or
# all.conf) while preserving RPM verification of S_IFLNK and root:root
# ownership, paired with hardening-verify's compensating readlink check.
%ghost %verify(not link) %{_sysconfdir}/dnf/automatic.conf.d/50-avalonos-autoupdate.conf

%changelog
* Fri Dec 18 2026 AvalonOS <avalonos@localhost> - 0.4.6-1
- Hotfix 0.4.6: align suite version to 0.4.6 and enforce /var/cache/akmods/tmp
  group checks (root or akmods) in hardening-verify alongside boot-integrity
  fixes.

* Sun Dec 13 2026 AvalonOS <avalonos@localhost> - 0.4.5-1
- Log failing automatic-update runner steps and bounded sanitized child
  output to the journal and standard error, and record the failing step in
  history and status.
- Allow SELinux RPM scriptlet transitions during automatic updates.
- Software Center opt-in automatic updates: Off, Security only, or All;
  polkit auth_admin authorization and no automatic reboots.
- Accept validated dnf5 replacing rows in Software Center transaction previews.
- Resolve stock timer aliases safely and log helper failures to the journal.
- Add automatic-run guard and release-URL gate.
- Include 0.4.0 fix batch: QA-H1 scan, QA-M1, P-L57..62,
  QA-L1..L3, and P-I109/111/112.

* Fri Dec 11 2026 AvalonOS <avalonos@localhost> - 0.4.0-1
- Package the Software Center, helpers, integrity tools and polkit agent.

* Sun Dec 06 2026 AvalonOS <avalonos@localhost> - 0.3.2-3
- net-menu Email Alerts page: certificate-check choice (public CA, pinned SHA-256 fingerprint, custom CA file) with input validation, explains the relay requirement, the TLS policy refusal and certificate failures, empties the password entry after Test or Clear and when the page is left, port validation matches the helper.

* Sun Dec 06 2026 AvalonOS <avalonos@localhost> - 0.3.2-2
- net-menu Email Alerts page: TLS is always required (no unencrypted
  option, port 465 note), readable TLS and login failure results from the
  test email, separate Save and Test time limits with an unknown result on
  a timeout, password held in a zeroized buffer only for Save.

* Sun Dec 06 2026 AvalonOS <avalonos@localhost> - 0.3.2-1
- Version follows the AvalonOS 0.3.2 suite (avalonos Requires
  avalonos-rs = %%{version}-%%{release}).

* Sat Dec 05 2026 AvalonOS <avalonos@localhost> - 0.3.1-1
- Version follows the AvalonOS 0.3.1 suite (avalonos Requires
  avalonos-rs = %%{version}-%%{release}); no program changes.

* Thu Dec 03 2026 AvalonOS <avalonos@localhost> - 0.3.0-1
- QA H-1: Requires libglvnd-gles%%{?_isa} (GTK4 loads libGLESv2 at run time;
  without it the net and monitor menus abort at launch).
- QA I-1: LICENSE.dependencies no longer contains the rpmbuild directory and
  rustc maps it to a fixed prefix (--remap-path-prefix), so the package is
  identical when built from different rpmbuild top directories.
- AvalonOS 0.3.0: new package. Rust ports of monitor-layout/monitor-menu,
  net-menu, avalonos-make-user and avalonos-update-center (Fedora 44 crates,
  offline build).
