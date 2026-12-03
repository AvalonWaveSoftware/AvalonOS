"""Entry point: avalonos-update-center [--demo]."""
from __future__ import annotations

import argparse
import sys
import signal

from . import __version__


def build_services(demo: bool):
    from .backend import RestartStatus, Services
    if demo:
        from .fake import FakeBackend, FakeFlatpakBackend, FakeRestart
        return Services(FakeBackend(delay=0.2), FakeFlatpakBackend(),
                        FakeRestart(RestartStatus(True, ("kernel-core",))))
    from .dnf5daemon import Dnf5DaemonBackend
    from .flatpak import FlatpakCliBackend
    from .restart import check_restart, notify_reboot
    return Services(Dnf5DaemonBackend(), FlatpakCliBackend(), check_restart, notify_reboot)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="avalonos-update-center",
                                 description="AvalonOS Update Center (dnf5daemon + Flatpak)")
    ap.add_argument("--demo", action="store_true", help="run against built-in sample data")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    from .backend import BackendError
    try:
        services = build_services(args.demo)
    except BackendError as exc:
        print("avalonos-update-center: %s" % exc, file=sys.stderr)
        return 1
    from .daemons import stop_helper_daemons
    app = None
    previous = {}

    def terminate(signum, _frame):
        raise SystemExit(128 + signum)

    try:
        from .ui import UpdateCenterApp
        app = UpdateCenterApp(services)
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            previous[sig] = signal.signal(sig, terminate)
        app.run()
        return 0
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if app is not None and app.transaction_running:
            print("update-center: transaction running; helper cleanup skipped", file=sys.stderr)
        else:
            try:
                services.rpm.close()
            except Exception as exc:
                print("update-center: session close: %s" % exc, file=sys.stderr)
            finally:
                stop_helper_daemons()
