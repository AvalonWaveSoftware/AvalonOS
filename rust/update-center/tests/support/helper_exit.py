#!/usr/bin/env python3
"""Exercise UI exit paths against a private systemd mock on a private bus."""
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

XML = '''<node>
<interface name="org.freedesktop.systemd1.Manager">
 <method name="GetUnit"><arg type="s" direction="in"/><arg type="o" direction="out"/></method>
 <method name="StopUnit"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="o" direction="out"/></method>
</interface>
<interface name="org.freedesktop.systemd1.Unit">
 <property name="ActiveState" type="s" access="read"/>
</interface>
</node>'''
UNITS = ('dnf5daemon-server.service', 'flatpak-system-helper.service')
PATHS = ('/org/freedesktop/systemd1/unit/dnf', '/org/freedesktop/systemd1/unit/flatpak')


def server(address, log):
    from gi.repository import Gio, GLib
    conn = Gio.DBusConnection.new_for_address_sync(address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
    conn.call_sync('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'RequestName', GLib.Variant('(su)', ('org.freedesktop.systemd1', 0)), None, Gio.DBusCallFlags.NONE, -1, None)
    node = Gio.DBusNodeInfo.new_for_xml(XML)
    def method(connection, sender, path, interface, member, params, invocation):
        args = params.unpack()
        with open(log, 'a', encoding='utf-8') as output:
            output.write(member + ' ' + ' '.join(args) + '\n')
        if member == 'GetUnit':
            invocation.return_value(GLib.Variant('(o)', (PATHS[UNITS.index(args[0])],)))
        elif member == 'StopUnit':
            invocation.return_value(GLib.Variant('(o)', ('/org/freedesktop/systemd1/job/1',)))
    def get_property(connection, sender, path, interface, prop):
        return GLib.Variant('s', 'active')
    conn.register_object('/org/freedesktop/systemd1', node.interfaces[0], method, None, None)
    for path in PATHS:
        conn.register_object(path, node.interfaces[1], method, get_property, None)
    print('READY', flush=True)
    GLib.MainLoop().run()


def run(binary):
    with tempfile.TemporaryDirectory(prefix='uc-helper-exit-') as tmp:
        bus = subprocess.Popen(['dbus-daemon', '--session', '--nofork', '--print-address=1'], stdout=subprocess.PIPE, text=True)
        mock = None
        try:
            address = bus.stdout.readline().strip()
            if not address:
                raise AssertionError('private bus failed to start')
            log = os.path.join(tmp, 'calls')
            mock = subprocess.Popen([sys.executable, __file__, '--server', address, log], stdout=subprocess.PIPE, text=True)
            if mock.stdout.readline().strip() != 'READY':
                raise AssertionError('systemd mock failed to start')
            env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=address, TERM='xterm-256color')
            def assert_stops():
                with open(log, encoding='utf-8') as handle:
                    lines = handle.read().splitlines()
                actual = [line for line in lines if line.startswith('StopUnit ')]
                assert actual == ['StopUnit dnf5daemon-server.service replace', 'StopUnit flatpak-system-helper.service replace'], lines
                os.unlink(log)
            # Early exit and terminal setup error must both attempt bounded cleanup.
            for args, expected in [(['--help'], 0), (['--bad-option'], 2), (['--demo'], 1)]:
                proc = subprocess.run([binary] + args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=8)
                assert proc.returncode == expected, (args, proc.returncode)
                assert_stops()
            for action in ('q', signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                master, slave = pty.openpty()
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 35, 110, 0, 0))
                proc = subprocess.Popen([binary, '--demo'], stdin=slave, stdout=slave, stderr=slave, env=env)
                os.close(slave)
                try:
                    ready = b''
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and b'AvalonOS' not in ready and proc.poll() is None:
                        if select.select([master], [], [], 0.1)[0]:
                            try:
                                ready += os.read(master, 65536)
                            except OSError:
                                break
                    assert b'AvalonOS' in ready, 'UI did not draw before exit'
                    if action == 'q':
                        os.write(master, b'q')
                    else:
                        os.kill(proc.pid, action)
                    deadline = time.monotonic() + 8
                    while proc.poll() is None and time.monotonic() < deadline:
                        if select.select([master], [], [], 0.1)[0]:
                            try:
                                os.read(master, 65536)
                            except OSError:
                                break
                    proc.wait(timeout=max(0.1, deadline - time.monotonic()))
                    assert proc.returncode == 0, (action, proc.returncode)
                    assert_stops()
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    os.close(master)
        finally:
            for child in (mock, bus):
                if child is not None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()


if __name__ == '__main__':
    if sys.argv[1] == '--server':
        server(sys.argv[2], sys.argv[3])
    else:
        run(sys.argv[1])
