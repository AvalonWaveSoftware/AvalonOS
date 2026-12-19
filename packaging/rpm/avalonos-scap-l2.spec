Name:           avalonos-scap-l2
Version:        0.4.6
Release:        1%{?dist}
Summary:        AvalonOS Workstation Level 2 SCAP content

License:        Apache-2.0 AND BSD-3-Clause
URL:            https://github.com/AvalonWaveSoftware/AvalonOS-SCAP-content
Source0:        ssg-avalonos-ds.xml
Source1:        avalonos-workstation-l2-tailoring.xml
Source2:        LICENSE
Source3:        LICENSE.upstream-BSD-3-Clause
Source4:        NOTICE

BuildArch:      noarch
BuildRequires:  openscap-scanner
Requires:       openscap-scanner

%description
AvalonOS Workstation Level 2 SCAP data stream and tailoring, derived from
ComplianceAsCode v0.1.83. This benchmark is not endorsed by CIS.

%prep
%setup -q -c -T
cp -p %{SOURCE2} %{SOURCE3} %{SOURCE4} .

%build
# The data stream and tailoring are prebuilt artifacts.

%check
oscap ds sds-validate %{SOURCE0}
oscap xccdf validate --skip-schematron %{SOURCE1}

%install
# Install into /usr/share/xml/scap/ssg. When scap-security-guide is
# present it already owns that directory; this package still declares
# ownership of the parent directories so a system without that guide
# satisfies packaged-directory checks (P-I12).
install -dpm 0755 %{buildroot}%{_datadir}/xml/scap/ssg
install -Dpm 0644 %{SOURCE0} %{buildroot}%{_datadir}/xml/scap/ssg/ssg-avalonos-ds.xml
install -Dpm 0644 %{SOURCE1} %{buildroot}%{_datadir}/xml/scap/ssg/avalonos-workstation-l2-tailoring.xml

%files
%license LICENSE LICENSE.upstream-BSD-3-Clause
%license NOTICE
%{_datadir}/xml/scap/ssg/ssg-avalonos-ds.xml
%{_datadir}/xml/scap/ssg/avalonos-workstation-l2-tailoring.xml

%changelog
* Fri Dec 18 2026 AvalonWave Software - 0.4.6-1
- Version follows the AvalonOS 0.4.6 hotfix suite; no content changes.

* Sun Dec 13 2026 AvalonWave Software - 0.4.5-1
- Software Center opt-in automatic updates: Off, Security only, or All;
  polkit auth_admin authorization and no automatic reboots.
- Add automatic-run guard and release-URL gate.
- Include 0.4.0 fix batch: QA-H1 scan, QA-M1, P-L57..62,
  QA-L1..L3, and P-I109/111/112.

* Wed Dec 02 2026 AvalonWave Software - 0.1.0-3
- Master Chief 2026-12-02 8:06 PM CT: drop the CIS login banner from the tailored profile: 16 banner rules deselected (banner_etc_issue_cis, banner_etc_issue_net_cis, banner_etc_motd_cis, the AvalonOS banner-text and tuigreet-issue rules, the GNOME banner rules, and owner/group/permission rules for /etc/issue, /etc/issue.net, /etc/motd); cis_banner_text value removed; datastream unchanged

* Tue Dec 01 2026 AvalonWave Software - 0.1.0-2
- Fix directory ownership: scap-l2 no longer owns Fedora SCAP XML directories;
  avalonos-cis no longer owns /etc/audit or /etc/audit/rules.d, and hw
  tmpfiles no longer creates /var/cache/akmods
- Add rpm-install-gate
- P-L22-011: audit-refresh uses print0 and skips odd names; include P-I38
  through P-I42, btop SC1007, and ctrlc C2 EOF handling
- Document first boot: GRUB minimum length 14, root remains 8, and retain
  the root password if GRUB setup fails

* Sat Nov 28 2026 AvalonWave Software - 0.1.0-1
- Initial package
- Master Chief 2026-11-28: License Apache-2.0 AND BSD-3-Clause;
  install under /usr/share/xml/scap/ssg/ with avalonos-prefixed names
- Master Chief 2026-11-29 11:11 CT: ship by default on the AvalonOS ISO
