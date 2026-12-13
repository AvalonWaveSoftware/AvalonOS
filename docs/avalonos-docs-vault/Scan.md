# Scan

`openscap-scanner` and `avalonos-scap-l2` are installed by default. `openscap-scanner` comes from Fedora. `avalonos-scap-l2` ships the datastream and tailoring from the ISO local repo; `avalonos-cis` is the hardening configuration package.

Run the scan on the installed machine. A container evaluation marks most machine rules `notapplicable`.

```sh
sudo sh -c 'umask 077
install -d -m 0700 /root/avalonos-scap
oscap xccdf eval \
  --profile xccdf_com.avalonwavesoftware_profile_avalonos_workstation_l2_tailored \
  --tailoring-file /usr/share/xml/scap/ssg/avalonos-workstation-l2-tailoring.xml \
  --results-arf /root/avalonos-scap/arf.xml \
  --report /root/avalonos-scap/report.html \
  /usr/share/xml/scap/ssg/ssg-avalonos-ds.xml'
```

The example writes the ARF and HTML report under a root-only directory (`install -d -m 0700 /root/avalonos-scap`, with `umask 077`) so they are not world-readable in `/tmp`. Review the report before sharing it. Open the HTML report in a browser. Exit code 0 means every selected rule passed; 2 means the scan finished but some rules failed; 1 means an error. Rules may also show `notapplicable` when not relevant to the system or `notselected`, including the four [Waivers](Waivers.md). With root locked (the first-boot default), `ensure_root_password_configured` (CIS 5.4.2.4) reports `fail`; see [Root-account](Root-account.md).
