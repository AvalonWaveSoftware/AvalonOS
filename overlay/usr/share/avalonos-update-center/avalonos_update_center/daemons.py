"""Best-effort shutdown of the helpers activated by Update Center."""
from __future__ import annotations

import sys
import threading
import time

from .dnf5daemon import unpack

UNITS = ("dnf5daemon-server.service", "flatpak-system-helper.service")
SERVICE = "org.freedesktop.systemd1"
PATH = "/org/freedesktop/systemd1"
MANAGER = "org.freedesktop.systemd1.Manager"
PROPERTIES = "org.freedesktop.DBus.Properties"


def stop_helper_daemons(bus=None, timeout=3.0) -> list[str]:
    """Request stops within a single deadline; return units successfully requested."""
    deadline = time.monotonic() + max(0.0, timeout)
    stopped = []
    expired = threading.Event()

    def remaining():
        seconds = deadline - time.monotonic()
        if expired.is_set() or seconds <= 0:
            raise TimeoutError("deadline exceeded")
        return max(1, int(seconds * 1000))

    def run():
        nonlocal bus
        try:
            if bus is None:
                from dasbus.connection import SystemMessageBus
                bus = SystemMessageBus()
            manager = bus.get_proxy(SERVICE, PATH, interface_name=MANAGER)
            for unit in UNITS:
                try:
                    path = manager.GetUnit(unit, timeout=remaining())
                    props = bus.get_proxy(SERVICE, path, interface_name=PROPERTIES)
                    state = unpack(props.Get("org.freedesktop.systemd1.Unit", "ActiveState",
                                             timeout=remaining()))
                    if state != "inactive":
                        manager.StopUnit(unit, "replace", timeout=remaining())
                        if not expired.is_set():
                            stopped.append(unit)
                except Exception as exc:
                    print("update-center: helper %s: %s" % (unit, (str(exc).splitlines() or [type(exc).__name__])[0]), file=sys.stderr)
        except Exception as exc:
            print("update-center: helper cleanup: %s" % ((str(exc).splitlines() or [type(exc).__name__])[0]), file=sys.stderr)

    worker = threading.Thread(target=run, daemon=True, name="helper-cleanup")
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()))
    if worker.is_alive():
        expired.set()
        print("update-center: helper cleanup timed out", file=sys.stderr)
    return list(stopped)
