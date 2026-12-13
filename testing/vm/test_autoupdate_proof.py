#!/usr/bin/env python3
"""Offline tests for VM proof delivery and lifecycle handling."""
import concurrent.futures
import http.client
import ssl
import socket
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("proof", Path(__file__).with_name("run-autoupdate-proof.py"))
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class ProofTests(unittest.TestCase):
    def test_scripts_have_valid_shell_and_no_automatic_reboot(self):
        scripts = [proof.guest_tls_script('-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n')]
        for body, marker in ((proof.build_mode_snapshot('before'), 'MODE_PRE'),
                             (proof.GUEST_COLLECT, 'COLLECT'),
                             (proof.GUEST_PREP_SET_619_INSTALL, 'PREP_A'),
                             (proof.GUEST_PREP_SET_619_EXISTING, 'PREP_A'),
                             (proof.GUEST_PREP_REMOVE_738, 'PREP_B'),
                             (proof.build_guest_mode_script('all'), 'AUTOUPDATE'),
                             (proof.build_guest_mode_script('security'), 'AUTOUPDATE')):
            scripts.append(proof.wrap_guest_script(body, marker))
        for script in scripts:
            result = subprocess.run(['/bin/bash', '-n'], input=script, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('trap finish EXIT', script)
            self.assertNotIn('systemctl reboot', script)
            self.assertNotIn('systemctl poweroff', script)

    def test_exit_trap_records_failure_and_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            script = proof.wrap_guest_script('exit 7', 'PREP_A').replace('P=/mnt/aosproof', 'P=' + temp).replace('sync || rc=1', ':')
            result = subprocess.run(['/bin/bash'], input=script, text=True, capture_output=True)
            self.assertEqual(result.returncode, 7)
            self.assertEqual(Path(temp, 'PREP_A.started').read_text(), 'STARTED\n')
            self.assertEqual(Path(temp, 'PREP_A.done').read_text(), 'rc=7\n')
            self.assertTrue(Path(temp, 'PREP_A.txt').exists())

    def test_wait_fails_fast_and_rejects_bad_marker(self):
        vm = mock.Mock()
        vm.alive.return_value = True
        with mock.patch.object(proof, 'read_proof', return_value=None), \
             mock.patch.object(proof.time, 'monotonic', side_effect=[0, 0, 0, 0, 301]), \
             mock.patch.object(proof.time, 'sleep'), mock.patch.object(proof, 'screen') as screen:
            self.assertEqual(proof.wait_done(vm, 'disk', 'PREP_A.done', 1800), (False, 'guest script never started'))
            screen.assert_called_once()
        with mock.patch.object(proof, 'read_proof', side_effect=['STARTED\n', 'rc=garbage\n']), \
             mock.patch.object(proof, 'screen'):
            self.assertEqual(proof.wait_done(vm, 'disk', 'PREP_A.done', 1800), (False, 'invalid script markers'))

    def test_sections_and_rc_fail_closed(self):
        self.assertEqual(proof.parse_rc('baseline_rc=0\n', 'baseline_rc'), 0)
        self.assertIsNone(proof.parse_rc('baseline_rc=0x\n', 'baseline_rc'))
        self.assertEqual(proof.parse_sections('=== SECTION: boot_baseline ===\nbaseline_rc=0\n')['boot_baseline'], 'baseline_rc=0')


class UpdateAllEvidenceTests(unittest.TestCase):
    def evidence(self, *, stock=1, scan=1, fixture="none", history=True, changed=False):
        before = "12345678-1234-1234-1234-123456789abc"
        after = "aaaaaaaa-1234-1234-1234-123456789abc" if changed else before
        sections = {
            "stock_dnf_config_scan": "scan_rc=%d" % stock,
            "dnf_config_scan": "scan_rc=%d" % scan,
            "fixture": fixture,
            "plan_rc": "plan_rc=0",
            "plan_json": '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[{}],"flatpak":[]}}',
            "update_rc": "update_rc=0",
            "update_json": '{"type":"progress"}\n{"type":"result","ok":true,"code":"ok"}',
            "history_tail": '{"verb":"update-all","result":"ok"}' if history else "",
            "boot_id_before": before, "boot_id_after": after,
            "list_boots_before": "0 " + before.replace("-", "") + " now",
            "list_boots_after": "0 " + before.replace("-", "") + " now",
            "needs_restarting": "nr_rc=1", "boot_baseline": "baseline_rc=0",
        }
        return "".join("=== SECTION: %s ===\n%s\n" % item for item in sections.items())

    def test_pass_and_fail_closed(self):
        evaluate = proof.evaluate_updateall_evidence
        self.assertTrue(all(evaluate(self.evidence(), True, True, True).values()))
        self.assertFalse(all(evaluate(self.evidence(scan=2), True, True, True).values()))
        self.assertFalse(all(evaluate(self.evidence(history=False), True, True, True).values()))
        self.assertFalse(all(evaluate(self.evidence(changed=True), True, True, True).values()))
        fixture = "TEST-ONLY fixture: forced WARN finding"
        self.assertTrue(all(evaluate(self.evidence(stock=0, fixture=fixture), True, True, True).values()))
        self.assertFalse(all(evaluate(self.evidence(stock=0), True, True, True).values()))


class RepoServerTests(unittest.TestCase):
    def test_tls_concurrency_and_http_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repodata = root / "repodata"
            repodata.mkdir()
            data = b"0123456789abcdefghijklmnopqrstuvwxyz"
            (repodata / "repomd.xml").write_bytes(data)
            (repodata / "repomd.xml.asc").write_bytes(b"signature")
            key, cert = root / "key.pem", root / "cert.pem"
            old = os.umask(0o077)
            try:
                result = subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"], capture_output=True, timeout=30)
            finally:
                os.umask(old)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            server = proof.LocalRepoServer(tmp, 0, str(cert), str(key))
            server.start()
            context = ssl._create_unverified_context()
            prefix = "/AvalonOS/repo/44/x86_64/repodata/"
            def request(path, method="GET", headers=None):
                conn = http.client.HTTPSConnection("127.0.0.1", server.port, context=context, timeout=5)
                try:
                    conn.request(method, path, headers=headers or {})
                    response = conn.getresponse()
                    return response.status, dict(response.getheaders()), response.read()
                finally:
                    conn.close()
            slow = socket.create_connection(("127.0.0.1", server.port), timeout=5)
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    responses = list(pool.map(lambda _: request(prefix + "repomd.xml"), range(8)))
                self.assertTrue(all(code == 200 and body == data for code, _, body in responses))
                status, headers, body = request(prefix + "repomd.xml", "HEAD")
                self.assertEqual((status, body, headers["Content-Length"]), (200, b"", str(len(data))))
                for value, expected in (("bytes=0-9", data[:10]), ("bytes=-5", data[-5:]), ("bytes=10-", data[10:])):
                    status, headers, body = request(prefix + "repomd.xml", headers={"Range": value})
                    self.assertEqual((status, body, int(headers["Content-Length"])), (206, expected, len(expected)))
                    self.assertIn("Content-Range", headers)
                status, headers, body = request(prefix + "repomd.xml", headers={"Range": "bytes=100-200"})
                self.assertEqual((status, headers["Content-Range"], body), (416, "bytes */36", b""))
                self.assertEqual(request(prefix + "repomd.xml", headers={"Range": "bytes=0-1,3-4"})[2], data)
                self.assertEqual(request(prefix + "%2e%2e/%2e%2e/key.pem")[0], 404)
                self.assertEqual(request(prefix + "repomd.xml.asc")[2], b"signature")
            finally:
                slow.close()
                server.stop()

    def test_rollback_clean_requires_exact_snapshot_and_failed_entry(self):
        pre = '{"verb":"old"}'
        failed = '{"verb":"autoupdate-set","to":"security","result":"failed"}'
        def section(name, value):
            return "=== SECTION: " + name + " ===\n" + value + "\n"
        ev = section("pkexec_rc", "pkexec_rc=1")
        for name in ("link", "avalon_timer", "dnf5_timer", "dnf_timer"):
            for phase in ("before", "after"):
                ev += section(name + "_" + phase, "disabled\nsnapshot_rc=1")
        ev += section("history_before", pre + "\nsnapshot_rc=0")
        ev += section("history_after", pre + "\n" + failed + "\nsnapshot_rc=0")
        self.assertTrue(proof.evaluate_mode_evidence("security", ev, True, True, None)["rollback_clean"])
        self.assertFalse(proof.evaluate_mode_evidence("security", ev.replace('"result":"failed"', '"result":"ok"'), True, True, None)["rollback_clean"])


if __name__ == '__main__':
    unittest.main()
