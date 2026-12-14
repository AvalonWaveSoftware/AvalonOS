#!/usr/bin/env python3
"""A disposable, scripted dnf5daemon peer for Rust integration tests.

It connects only to the private bus address provided on argv; no system bus or
host package state is used. The payloads mirror offline/update-center/fakebus.py.
"""
import copy
import json
import sys
import time
from gi.repository import Gio, GLib

address, log_path, scenario = sys.argv[1:]
REPO_LIST_CALLS = [0]
SESSION = '/org/rpm/dnf/v0/s1'
SERVICE = 'org.rpm.dnf.v0'
XML = '''<node>
 <interface name="org.rpm.dnf.v0.TestControl">
  <method name="AddOutside"/>
 </interface>
 <interface name="org.rpm.dnf.v0.SessionManager">
  <method name="open_session"><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>
  <method name="close_session"><arg type="o" direction="in"/><arg type="b" direction="out"/></method>
 </interface>
 <interface name="org.rpm.dnf.v0.Base">
  <method name="clean_with_options"><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/><arg type="b" direction="out"/><arg type="s" direction="out"/></method>
  <method name="read_all_repos"><arg type="b" direction="out"/></method>
 </interface>
 <interface name="org.rpm.dnf.v0.rpm.Rpm">
  <method name="list"><arg type="a{sv}" direction="in"/><arg type="aa{sv}" direction="out"/></method>
  <method name="upgrade"><arg type="as" direction="in"/><arg type="a{sv}" direction="in"/></method>
 </interface>
 <interface name="org.rpm.dnf.v0.Advisory">
  <method name="list"><arg type="a{sv}" direction="in"/><arg type="aa{sv}" direction="out"/></method>
 </interface>
 <interface name="org.rpm.dnf.v0.Goal">
  <method name="resolve"><arg type="a{sv}" direction="in"/><arg type="a(sssa{sv}a{sv})" direction="out"/><arg type="u" direction="out"/></method>
  <method name="get_transaction_problems_string"><arg type="as" direction="out"/></method>
  <method name="reset"/>
  <method name="do_transaction"><arg type="a{sv}" direction="in"/></method>
 </interface>
 <interface name="org.rpm.dnf.v0.rpm.Repo">
  <method name="list"><arg type="a{sv}" direction="in"/><arg type="aa{sv}" direction="out"/></method>
  <method name="confirm_key"><arg type="s" direction="in"/><arg type="b" direction="in"/></method>
 </interface>
</node>'''

def variant(v):
    if isinstance(v, GLib.Variant):
        return v
    if isinstance(v, bool):
        return GLib.Variant('b', v)
    if isinstance(v, str):
        return GLib.Variant('s', v)
    if isinstance(v, int):
        return GLib.Variant('t', v)
    if isinstance(v, list):
        return GLib.Variant('aa{sv}', [row(x) for x in v])
    raise TypeError(type(v))

def row(data):
    return {k: variant(v) for k, v in data.items()}

available = [
 {'name':'openssl-libs','arch':'x86_64','evr':'1:3.5.1-3.fc44','repo_id':'updates','summary':'crypto','download_size':2400000},
 {'name':'vim-data','arch':'noarch','evr':'2:9.2.1302-3.fc44','repo_id':'updates','summary':'vim data','download_size':30000}]
installed = [
 {'name':'openssl-libs','arch':'x86_64','evr':'1:3.5.1-1.fc44','changelogs':GLib.Variant('a(xss)', [(1700000000, 'Old <o@x> - 1:3.5.1-1', '- old')])},
 {'name':'vim-data','arch':'noarch','evr':'2:9.2.1302-2.fc44'}]
if scenario == 'unmatched':
    available.append({'name':'newthing','arch':'x86_64','evr':'1-1.fc44','repo_id':'updates','summary':'not installed','download_size':1})
if scenario == 'new_changelog':
    available[0]['changelogs'] = GLib.Variant('a(xss)', [(1800000000, 'New <n@x> - 1:3.5.1-3', '- CVE fix')])
if scenario == 'controls':
    available.append({'name':'bad\x1bpkg','arch':'x86_64','evr':'1-1','repo_id':'updates','summary':'x','download_size':1})
    installed.append({'name':'bad\x1bpkg','arch':'x86_64','evr':'1-0'})
if scenario == 'avalonos_empty_unloaded':
    available.clear()
    installed.clear()
snapshot_available, snapshot_installed = [], []
advisories = [
 {'name':'FEDORA-2026-sec1','type':'security','severity':'Critical','title':'openssl','collections':[{'packages':[{'n':'openssl-libs','a':'x86_64'},{'n':'openssl-libs','a':'i686'}]}]},
 {'name':'FEDORA-2026-bug1','type':'bugfix','severity':'None','title':'vim','collections':[{'packages':[{'n':'vim-data','a':'noarch'}]}]}]

conn = Gio.DBusConnection.new_for_address_sync(address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
conn.call_sync('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'RequestName', GLib.Variant('(su)', (SERVICE, 0)), None, Gio.DBusCallFlags.NONE, -1, None)

def call(connection, sender, path, interface, method, parameters, invocation):
    global snapshot_available, snapshot_installed
    args = parameters.unpack()
    with open(log_path, 'a', encoding='utf-8') as output:
        output.write(json.dumps({'interface':interface, 'method':method, 'signature':parameters.get_type_string()[1:-1], 'args':args}) + '\n')
    if method == 'AddOutside':
        available.append({'name':'outside','arch':'x86_64','evr':'2-1','repo_id':'new','summary':'','download_size':1})
        installed.append({'name':'outside','arch':'x86_64','evr':'1-1'})
        invocation.return_value(None)
    elif method == 'open_session':
        snapshot_available, snapshot_installed = copy.copy(available), copy.copy(installed)
        invocation.return_value(GLib.Variant('(o)', (SESSION,)))
    elif method == 'close_session':
        invocation.return_value(GLib.Variant('(b)', (True,)))
    elif method == 'clean_with_options':
        if scenario == 'cache':
            result = (False, 'Cannot iterate cache')
        elif scenario == 'absent_cache':
            result = (False, 'Cannot iterate the cache directory: \"/var/cache/dnf5daemon-server\".')
        elif scenario == 'controls':
            result = (False, 'before\x1b]0;title\x07after')
        else:
            result = (True, '')
        invocation.return_value(GLib.Variant('(bs)', result))
    elif method == 'read_all_repos':
        if scenario == 'refresh_key':
            connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'repo_key_import_request', GLib.Variant('(osasssx)', (SESSION, 'ABCD1234', ['User'], 'FPR', 'https://example.invalid/key', 0)))
            connection.flush_sync(None)
        elif scenario == 'avalonos_download_error':
            connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'download_end', GLib.Variant('(osus)', (SESSION, 'repo:avalonos', 2, 'Cannot download repomd.xml\x1b]0;bad\x07')))
            connection.flush_sync(None)
        invocation.return_value(GLib.Variant('(b)', (True,)))
    elif method == 'list':
        if interface.endswith('.Repo'):
            opts = args[0]
            enable_disable = opts.get('enable_disable', 'enabled')
            patterns = opts.get('patterns', [])
            if scenario in ('avalonos_unloaded', 'avalonos_empty_unloaded'):
                repos = [{'id': 'avalonos', 'enabled': True, 'cache_updated': GLib.Variant('x', -1), 'pkgs': GLib.Variant('t', 0)}]
            elif scenario == 'avalonos_expired_unloaded':
                repos = [{'id': 'avalonos', 'enabled': True, 'cache_updated': GLib.Variant('x', 1700000000), 'pkgs': GLib.Variant('t', 0)}]
            elif scenario == 'avalonos_disabled':
                repos = [{'id': 'avalonos', 'enabled': False, 'cache_updated': GLib.Variant('x', -1), 'pkgs': GLib.Variant('t', 0)}]
            elif scenario == 'avalonos_malformed':
                repos = [{'id': 'avalonos', 'enabled': 'yes', 'cache_updated': GLib.Variant('x', 1700000000), 'pkgs': GLib.Variant('t', 5)}]
            elif scenario == 'avalonos_download_error':
                connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'download_end', GLib.Variant('(osus)', (SESSION, 'repo:avalonos', 2, 'Cannot download repomd.xml\x1b]0;bad\x07')))
                connection.flush_sync(None)
                repos = [{'id': 'avalonos', 'enabled': True, 'cache_updated': GLib.Variant('x', 1700000000), 'pkgs': GLib.Variant('t', 5)}]
            elif scenario in ('avalonos_late_unloaded', 'avalonos_late_signal'):
                REPO_LIST_CALLS[0] += 1
                if REPO_LIST_CALLS[0] > 1 and scenario == 'avalonos_late_unloaded':
                    repos = [{'id': 'avalonos', 'enabled': True, 'cache_updated': GLib.Variant('x', 1700000000), 'pkgs': GLib.Variant('t', 0)}]
                else:
                    repos = [{'id': 'avalonos', 'enabled': True, 'cache_updated': GLib.Variant('x', 1700000000), 'pkgs': GLib.Variant('t', 12)}]
                    if REPO_LIST_CALLS[0] > 1 and scenario == 'avalonos_late_signal':
                        # Preview finished cleanly. The commit-time re-verify still sees the
                        # repo loaded, but a download_end failure arrives first; the reply is
                        # held so the listener has queued the event before commit drains.
                        connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'download_end', GLib.Variant('(osus)', (SESSION, 'repo:avalonos', 2, 'late failure')))
                        connection.flush_sync(None)
                        reply = GLib.Variant('(aa{sv})', ([row(r) for r in repos],))
                        GLib.timeout_add(300, lambda: (invocation.return_value(reply), False)[-1])
                        return
            else:
                repos = [{'id': 'avalonos', 'enabled': True, 'cache_updated': GLib.Variant('x', 1700000000), 'pkgs': GLib.Variant('t', 12)}]
            if enable_disable == 'enabled':
                repos = [r for r in repos if r.get('enabled') is True]
            elif enable_disable == 'disabled':
                repos = [r for r in repos if r.get('enabled') is False]
            if patterns:
                repos = [r for r in repos if r.get('id') in patterns]
            invocation.return_value(GLib.Variant('(aa{sv})', ([row(r) for r in repos],)))
            return
        if interface.endswith('Advisory') and scenario == 'advisory_failure':
            invocation.return_dbus_error('org.rpm.dnf.v0.Error.Failed', 'Advisory.list failed')
            return
        if scenario == 'info_key' and interface.endswith('Rpm'):
            connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'repo_key_import_request', GLib.Variant('(osasssx)', (SESSION, 'ABCD1234', ['User'], 'FPR', 'https://example.invalid/key', 0)))
            connection.flush_sync(None)
        elif scenario == 'info_key_u64' and interface.endswith('Rpm'):
            connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'repo_key_import_request', GLib.Variant('(osassst)', (SESSION, 'ABCD1234', ['User'], 'FPR', 'https://example.invalid/key', 0)))
            connection.flush_sync(None)
        elif scenario == 'info_key_bad' and interface.endswith('Rpm'):
            connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'repo_key_import_request', GLib.Variant('(s)', ('nope',)))
            connection.flush_sync(None)
        if interface.endswith('Advisory'):
            rows = advisories
        else:
            opts = args[0]
            rows = snapshot_available if opts.get('scope') == 'upgrades' else snapshot_installed
            patterns = opts.get('patterns', [])
            rows = [r for r in rows if not patterns or r['name'] in patterns]
        invocation.return_value(GLib.Variant('(aa{sv})', ([row(r) for r in rows],)))
    elif method == 'resolve':
        if scenario == 'preview_key':
            connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'repo_key_import_request', GLib.Variant('(osasssx)', (SESSION, 'ABCD1234', ['User'], 'FPR', 'https://example.invalid/key', 0)))
            connection.flush_sync(None)
        objects = [('Package','Upgrade','User',{},row({'name':'openssl-libs','evr':'1:3.5.1-3.fc44','arch':'x86_64'})), ('Package','Replaced','User',{},row({'name':'openssl-libs','evr':'1:3.5.1-1.fc44','arch':'x86_64'}))]
        if scenario == 'obsolete':
            objects[1] = ('Package','Replaced','User',{},row({'name':'old','evr':'1','arch':'i686'}))
        invocation.return_value(GLib.Variant('(a(sssa{sv}a{sv})u)', (objects if scenario != 'resolve_failure' else [], 2 if scenario == 'resolve_failure' else 0)))
    elif method == 'get_transaction_problems_string':
        invocation.return_value(GLib.Variant('(as)', (['nothing provides libfoo'],)))
    elif method == 'do_transaction' and scenario == 'denied':
        invocation.return_dbus_error('org.freedesktop.DBus.Error.AccessDenied', 'Not authorized')
    elif method == 'do_transaction':
        connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.rpm.Rpm', 'transaction_elem_progress', GLib.Variant('(ostt)', (SESSION, 'openssl-libs-1:3.5.1-3.fc44.x86_64', 1, 2)))
        connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.rpm.Rpm', 'transaction_elem_progress', GLib.Variant('(ostt)', ('/org/rpm/dnf/v0/other', 'someone-else', 1, 2)))
        if scenario in ('key_request', 'controls'):
            bad = 'before\x1b]0;title\x07after'
            if scenario == 'controls':
                connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'download_add_new', GLib.Variant('(otst)', (SESSION, 1, bad, 100)))
                connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.rpm.Rpm', 'transaction_elem_progress', GLib.Variant('(ostt)', (SESSION, bad, 1, 2)))
            key = bad if scenario == 'controls' else 'ABCD1234'
            connection.emit_signal(None, SESSION, 'org.rpm.dnf.v0.Base', 'repo_key_import_request', GLib.Variant('(osasssx)', (SESSION, key, ['Evil <e@x>'], 'FPR', bad if scenario == 'controls' else 'https://evil.invalid/key', 0)))
        connection.flush_sync(None)
        time.sleep(1.5 if scenario == 'slow_transaction' else 0.1)
        if scenario in ('panic_progress', 'slow_transaction'):
            with open(log_path, 'a', encoding='utf-8') as output:
                output.write(json.dumps({'interface':interface, 'method':'transaction_finished', 'signature':'', 'args':[]}) + '\n')
        invocation.return_value(None)
    else:
        invocation.return_value(None)

node = Gio.DBusNodeInfo.new_for_xml(XML)
for iface in node.interfaces:
    path = '/org/rpm/dnf/v0' if iface.name.endswith(('SessionManager', 'TestControl')) else SESSION
    conn.register_object(path, iface, call, None, None)
print('READY', flush=True)
GLib.MainLoop().run()
