# CIS first scan

About two minutes after your first login, AvalonOS runs one CIS compliance scan in the background at idle priority, so it does not slow your login. The scan takes a few minutes. When it finishes, open `~/AvalonOS-CIS-report.html` in Zen. If Zen cannot open it, copy it to `~/Downloads` and open the copy. Only you can read it (mode `0600`).

The scan only checks the system. It changes nothing (it never runs `--remediate`). It uses the same tailored Level 2 profile as [Scan](Scan.md).

The scan runs once. `/var/lib/avalonos/cis-firstscan.done` records that it finished. If it fails before finishing, it runs again at your next login. To scan again later, use the root-only command in [Scan](Scan.md).

The report leaves out system characteristics (`--without-syschar`), so it contains no password hashes. Detailed results stay in `/var/lib/avalonos/cis-firstscan/results.xml`, readable by root only.

Expected results:

- `ensure_root_password_configured` (CIS 5.4.2.4, "Ensure root account access is controlled") **fails** if you left the root password empty at first boot (root stays locked). It passes when root has a password. See [Root-account](Root-account.md).
- The four [Waivers](Waivers.md) show `notselected`.
- Some other rules may also fail on a fresh install. The report names each one and how to fix it.
