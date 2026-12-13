# h1d fixes

QA-045-H1 part B adds a read-only helper, `/usr/libexec/avalonos/sc-update-list`, and a four-state cross-check so Software Center does not paint a pending-update count when the daemon list and the helper list disagree, or when the helper fails.

## Polkit default

`org.avalonos.softwarecenter.update-list` is a new action. Its defaults are `allow_any=no`, `allow_inactive=no`, and `allow_active=yes`.

`allow_active=yes` is the reviewed design for this action only. The binary accepts one verb, `list-updates`, reads only `{}`, and runs a fixed `dnf5` argv: `upgrade --assumeno` plus two `repoquery` calls with no package names. It does not download, apply, or write history. Refresh and startup can therefore list updates without an admin password, which matches the help line that you can look at every screen without being an administrator. Changing the system still uses the existing actions and still asks for a password.

This is not a weakening of those actions. `apps`, `docs`, `update-all`, `source`, `core-source`, and `autoupdate` stay `auth_admin`. The rules file was not edited. `50-avalonos-softwarecenter.rules` still returns `NO` for every `org.avalonos.softwarecenter.*` id unless the subject is in `wheel`, and `privileged_entry` checks `wheel` again. `allow_any` and `allow_inactive` stay `no`.

The Team Lead must approve the `yes` default. Risk accepted: an active local `wheel` session may run this fixed root argv without a prompt. A non-wheel caller is `unauthorized`. That helper failure is `Unknown`, so the UI hides the daemon list instead of showing it or a zero. That is the design table, not a bug.

`testing/vm/sc-polkit-check.sh` expects `implicit active: yes` for this action id only. Every other action must still be `implicit active: auth_admin`.

## Solver and EVR

`list_pending` calls the private `resolve` used by update-all. `dispatch` still rejects `list-updates`. `available_evr` and `installed_evr` are the repoquery `%{evr}` strings, not the transaction-table Version. Epochs are kept, so `1:1.0-1` is not equal to `2:1.0-1`. Several installed EVRs for the same name and arch (installonly, such as kernels) are joined to the newest by RPM epoch/version/release comparison. A duplicate available `(name, arch)` is an error. Detail above 64 KiB, a timeout, bad UTF-8, or a duplicate EVR is `ok: false` with a short string and no partial package array.

## UI

`Ready` keeps the daemon rows when both sides report the same `(name, arch, available_evr)` set, including both empty. `HelperOnly` shows the helper list when the daemon failed and the helper succeeded, including a helper zero, and marks advisory data unavailable. `Disagree` and `Unknown` clear the rows, block Full update, and never show a count. `Reply::Loaded` sets `loading=false` and does not replace an Unknown or Disagree status, including when the text is `Updates loaded.`. Flatpak errors may change that status only while Ready or HelperOnly. Tests inject the helper as a function. They do not spawn pkexec. The demo and the existing fake worker use an agreeing helper so sample rows stay visible; production `Worker::start(false)` calls `call_detached`.

`updateall.rs` is compiled into both binaries with `#[path]`, so the file allows `dead_code` the same way `core.rs` does. `sc-update-all` does not call `list_pending`. `sc-update-list` does not call `dispatch`.

Cargo was not available in this environment, so compilation was reasoned about and not claimed. The build host runs cargo afterwards.
