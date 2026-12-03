#!/usr/bin/env python3
"""Minimal org.freedesktop.login1 stand-in for autotyper-logind-gate.sh.

It owns the well-known name on the (real) dbus-daemon system bus and serves
only the Session.LockedHint property that the typist reads through the real
libsystemd sd_bus_get_property_trivial(). The value is read from
<state-dir>/<id>.locked ("1" or "0") on every Get, so the gate can flip it in
the middle of a typing run. A session without a state file makes Get fail,
which the typist must treat as locked (fail closed).

This is NOT systemd-logind: the session/user files that sd_uid_get_display()
and sd_session_*() read are written by the gate in logind's own file format.
"""
import pathlib
import sys

import gi
gi.require_version('Gio', '2.0')
from gi.repository import Gio, GLib

state_dir = pathlib.Path(sys.argv[1])
IDS = ['c%d' % i for i in range(1, 10)]
XML = '''<node><interface name="org.freedesktop.login1.Session">
<property name="LockedHint" type="b" access="read"/>
</interface></node>'''
info = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]


def getter(_c, _sender, path, _iface, prop):
    sid = path.rsplit('/', 1)[1]
    if prop != 'LockedHint':
        raise GLib.Error('unknown property')
    try:
        value = (state_dir / (sid + '.locked')).read_text().strip()
    except OSError:
        raise GLib.Error.new_literal(Gio.dbus_error_quark(), 'no such session', 0)
    return GLib.Variant('b', value == '1')


def on_bus(conn, _name):
    for sid in IDS:
        conn.register_object('/org/freedesktop/login1/session/' + sid, info, None, getter, None)


def on_acquired(_c, _n):
    print('mock-login1 ready', flush=True)


Gio.bus_own_name(Gio.BusType.SYSTEM, 'org.freedesktop.login1', Gio.BusNameOwnerFlags.NONE,
                 on_bus, on_acquired, None)
GLib.MainLoop().run()
