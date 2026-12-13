#!/usr/bin/env python3
"""Offline tests for VM proof delivery and lifecycle handling."""
import concurrent.futures
import http.client
import json
import re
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
                             (proof.build_guest_mode_script('security'), 'AUTOUPDATE'),
                             (proof.build_guest_updateall_pre_script(), 'UA_PRE'),
                             (proof.build_guest_updateall_plan_script(), 'UA_PLAN'),
                             (proof.build_guest_updateall_remediate_script(), 'UA_REMED'),
                             (proof.build_guest_updateall_plan_script(), 'UA_REPLAN'),
                             (proof.build_guest_updateall_prepare_apply_script(), 'UA_PREP_APPLY'),
                             (proof.build_guest_updateall_apply_script(), 'UA_APPLY'),
                             (proof.build_guest_updateall_script(), 'UPDATE_ALL')):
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

    def test_generated_updateall_scripts_syntax_path_quoting_and_no_reboot(self):
        builders = (
            (proof.build_guest_updateall_pre_script(), "UA_PRE"),
            (proof.build_guest_updateall_plan_script(), "UA_PLAN"),
            (proof.build_guest_updateall_remediate_script(), "UA_REMED"),
            (proof.build_guest_updateall_plan_script(), "UA_REPLAN"),
            (proof.build_guest_updateall_prepare_apply_script(), "UA_PREP_APPLY"),
            (proof.build_guest_updateall_apply_script(), "UA_APPLY"),
            (proof.build_guest_updateall_script(), "UPDATE_ALL"),
        )
        for raw, marker in builders:
            wrapped = proof.wrap_guest_script(raw, marker)
            for script in (raw, wrapped):
                res = subprocess.run(["/bin/bash", "-n"], input=script, text=True, capture_output=True)
                self.assertEqual(res.returncode, 0, "%s: %s" % (marker, res.stderr))
                self.assertIn("PATH=/usr/sbin:/usr/bin", script)
                self.assertIn("LC_ALL=C", script)
                self.assertNotIn("eval ", script)
                for forbidden in ("reboot", "shutdown", "poweroff", "halt", "kexec"):
                    self.assertIsNone(
                        re.search(r"\b%s\b" % forbidden, script.lower()),
                        "%s contains %s" % (marker, forbidden),
                    )
            self.assertIn("trap finish EXIT", wrapped)
            # Compile-check any embedded Python heredocs so guest helpers cannot fail with SyntaxError.
            for py_block in re.findall(r"<<'PYEOF'\n(.*?)\nPYEOF\n", raw, flags=re.S):
                compile(py_block, "%s-pyeof" % marker, "exec")
            # Every $P expansion in shell lines must be quoted (exclude embedded Python heredocs).
            shell_only = re.sub(r"<<'PYEOF'\n.*?\nPYEOF\n", "", raw, flags=re.S)
            self.assertIsNone(re.search(r'(?<!")\$P\b', shell_only), "%s has unquoted $P" % marker)

        collector = proof.build_guest_updateall_script()
        for section in (
            "boot_id_before", "list_boots_before", "stock_dnf_config_scan",
            "fixture", "dnf_config_scan", "plan_rc", "plan_json", "plan_stderr",
            "plan_packages", "update_rc", "update_json", "update_stderr",
            "history_tail", "journal", "boot_id_after", "list_boots_after",
            "needs_restarting", "boot_baseline",
        ):
            self.assertIn("=== SECTION: %s ===" % section, collector)

    def test_empty_plan_detection(self):
        empty_ok = '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[],"flatpak":[]}}'
        nonempty_rpm = '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[{"name":"tzdata"}],"flatpak":[]}}'
        nonempty_fp = '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[],"flatpak":[{"ref":"app/x/x/s"}]}}'
        self.assertTrue(proof.is_empty_updateall_plan("plan_rc=0\n", empty_ok))
        self.assertFalse(proof.is_empty_updateall_plan("plan_rc=1\n", empty_ok))
        self.assertFalse(proof.is_empty_updateall_plan("plan_rc=0\n", nonempty_rpm))
        self.assertFalse(proof.is_empty_updateall_plan("plan_rc=0\n", nonempty_fp))
        self.assertFalse(proof.is_empty_updateall_plan("plan_rc=0\n", "not-json"))

    def test_embedded_plan_extractor_outputs_detail_json_and_packages(self):
        script = proof.build_guest_updateall_prepare_apply_script()
        blocks = re.findall(r"<<'PYEOF'\n(.*?)\nPYEOF\n", script, flags=re.S)
        self.assertEqual(len(blocks), 1)
        extractor = blocks[0]
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp, "UA_PLAN.out")
            req = Path(tmp, "UA_PLAN_REQ.json")
            pkgs = Path(tmp, "UA_PLAN_PKGS.txt")
            detail = {
                "rpm": [{"name": "tzdata", "nevra": "tzdata-2026a-1.fc44.noarch", "arch": "noarch", "repo": "updates", "action": "upgrade"}],
                "flatpak": [],
                "sources": {"updates": 1},
                "third_party": [],
                "components": 1,
            }
            src.write_text(json.dumps({"type": "result", "ok": True, "code": "ok", "detail": detail}), encoding="utf-8")
            res = subprocess.run(["/usr/bin/python3", "-", str(src), str(req), str(pkgs)], input=extractor, text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(req.read_text(encoding="utf-8")), detail)
            self.assertIn("rpm upgrade tzdata-2026a-1.fc44.noarch updates", pkgs.read_text(encoding="utf-8"))

            # Empty plan must fail closed with non-zero exit code.
            req.unlink()
            src.write_text(json.dumps({"type": "result", "ok": True, "code": "ok", "detail": {"rpm": [], "flatpak": []}}), encoding="utf-8")
            res_empty = subprocess.run(["/usr/bin/python3", "-", str(src), str(req), str(pkgs)], input=extractor, text=True, capture_output=True)
            self.assertNotEqual(res_empty.returncode, 0)
            self.assertFalse(req.exists())

    def test_step_update_all_stub_vm_pass_fixture_header_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "autoupdate-uefi.qcow2")
            src_vars = os.path.join(tmp, "autoupdate-uefi-VARS.fd")
            proof_img = os.path.join(tmp, "proof.img")
            Path(disk).write_bytes(b"qcow2-stub")
            Path(src_vars).write_bytes(b"vars-stub")
            fixture = proof.UPDATEALL_FIXTURE_HEADER
            ev = self.evidence(stock=0, scan=1, fixture=fixture)
            ev += "=== SECTION: remediation ===\nTEST-ONLY empty-plan remediation: downgraded tzdata\n"

            plan_empty = '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[],"flatpak":[]}}'
            plan_full = '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[{"name":"tzdata"}],"flatpak":[]}}'
            plan_reads = {"count": 0}
            commands_typed: list[str] = []

            class StubVM:
                def __init__(self, name, fw_pair, disk_path, out_dir, tag, extra, proof_path, kit, mem_mb):
                    self.name = name
                    self.disk_path = disk_path
                    self.extra = extra
                    self.out = out_dir
                    self.tag = tag
                    self.powered_down = False
                    self.stopped = False

                def start(self):
                    pass

                def alive(self):
                    return not self.powered_down

                def line(self, text, *, secret=False):
                    commands_typed.append(text)

                def line_secret(self, secret_text):
                    commands_typed.append("<SECRET>")

                def shot(self, path):
                    Path(path).write_bytes(b"\x89PNG" + b"0" * 1200)
                    return True

                def powerdown(self, timeout=90):
                    self.powered_down = True
                    return 0

                def stop(self):
                    self.stopped = True

            def fake_run_cmd(argv, **kwargs):
                if argv[:3] == [proof.QEMU_IMG, "convert", "-O"]:
                    Path(argv[5]).write_bytes(b"throwaway-copy")
                return subprocess.CompletedProcess(argv, 0, "", "")

            def fake_read_proof(path, name):
                if name.endswith(".started"):
                    return "STARTED\n"
                if name.endswith(".done"):
                    return None
                if name == "UA_PLAN.rc":
                    return "plan_rc=0\n"
                if name == "UA_PLAN.out":
                    plan_reads["count"] += 1
                    return plan_empty if plan_reads["count"] == 1 else plan_full
                if name == "UA_PLAN_EXTRACT.rc":
                    return "extract_rc=0\n"
                if name == "UPDATE_ALL.txt":
                    return ev
                return None

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd) as run_cmd_mock, \
                 mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "VM", StubVM), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "sudo_auth_vt"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "run_guest", return_value=(True, "")), \
                 mock.patch.object(proof, "wait_done", return_value=(True, "")), \
                 mock.patch.object(proof, "read_proof", side_effect=fake_read_proof), \
                 mock.patch.object(proof.time, "sleep"):
                res = proof.step_update_all(
                    "autoupdate-uefi", ("/c", "/v"), disk, tmp, tmp, "qa", "pw", proof_img, 4096, 10,
                )

            self.assertEqual(res["status"], "PASS", res)
            self.assertTrue(all(res["checks"].values()))
            # Verify qemu-img convert used argv list and throwaway files were deleted.
            run_cmd_mock.assert_called_once_with(
                [proof.QEMU_IMG, "convert", "-O", "qcow2", disk, os.path.join(tmp, "update-all-fresh.qcow2")],
                check=True,
            )
            self.assertFalse(os.path.exists(os.path.join(tmp, "update-all-fresh.qcow2")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "update-all-VARS.fd")))
            self.assertTrue(os.path.exists(disk))
            # Verify empty-plan remediation and re-plan ran.
            self.assertTrue(any("updateall-remediate.sh" in c for c in commands_typed))
            self.assertTrue(any("updateall-replan.sh" in c for c in commands_typed))
            self.assertTrue(any("updateall-apply.sh" in c for c in commands_typed))
            # Verify evidence header flags forced WARN fixture and remediation.
            ev_text = Path(tmp, "evidence-update-all.txt").read_text(encoding="utf-8")
            self.assertTrue(ev_text.startswith(fixture + "\n"))
            self.assertIn("CHECK scan warning rc 1: PASS", ev_text)

    def test_step_update_all_deletes_throwaway_disk_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "autoupdate-uefi.qcow2")
            Path(disk).write_bytes(b"qcow2-stub")

            def fake_run_cmd(argv, **kwargs):
                Path(argv[5]).write_bytes(b"throwaway-copy")
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd), \
                 mock.patch.object(proof, "make_proof", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    proof.step_update_all(
                        "autoupdate-uefi", ("/c", "/v"), disk, tmp, tmp, "qa", "pw",
                        os.path.join(tmp, "proof.img"), 4096, 10,
                    )
            self.assertFalse(os.path.exists(os.path.join(tmp, "update-all-fresh.qcow2")))

    def test_main_wiring_order_and_update_all_failure_does_not_block_later_steps(self):
        self.assertEqual(
            proof.ALL_STEP_NAMES[:4],
            ("fresh_install", "fresh_boot", "update_all", "prep_security"),
        )
        for update_all_status, expected_rc, expected_overall in (
            ("FAIL", 1, "FAIL"),
            ("PASS", 0, "PASS"),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "out")
                call_order: list[str] = []
                fake_srv = mock.Mock(layout="webroot")

                def fake_install(*args, **kwargs):
                    call_order.append("fresh_install")
                    return os.path.join(out, "autoupdate-uefi.qcow2"), {"status": "PASS", "checks": {"ok": True}}

                def fake_boot(*args, **kwargs):
                    tag = args[5]
                    step_name = {"fresh": "fresh_boot", "post-security": "post_reboot_security", "post-all": "post_reboot_all"}[tag]
                    call_order.append(step_name)
                    return {"status": "PASS", "checks": {"ok": True}}

                def fake_update_all(*args, **kwargs):
                    call_order.append("update_all")
                    return {"status": update_all_status, "checks": {"ok": update_all_status == "PASS"}}

                def fake_prep(*args, **kwargs):
                    label = args[5]
                    call_order.append("prep_" + label)
                    return {"status": "PASS", "checks": {"ok": True}}

                def fake_mode(*args, **kwargs):
                    mode = args[5]
                    call_order.append("mode_" + mode)
                    return {"status": "PASS", "checks": {"ok": True}}

                with mock.patch.object(proof, "check_host_prereqs", return_value=("/c", "/v")), \
                     mock.patch.object(proof, "read_test_password", return_value="pw"), \
                     mock.patch.object(proof, "make_tls_server", return_value=fake_srv), \
                     mock.patch.object(proof, "step_install", side_effect=fake_install), \
                     mock.patch.object(proof, "step_boot_and_check", side_effect=fake_boot), \
                     mock.patch.object(proof, "step_update_all", side_effect=fake_update_all), \
                     mock.patch.object(proof, "step_prep_downgrade", side_effect=fake_prep), \
                     mock.patch.object(proof, "step_autoupdate_mode", side_effect=fake_mode), \
                     mock.patch.object(proof, "cleanup_qcow2_disks", return_value=[]), \
                     mock.patch.object(proof, "write_sha256sums"):
                    rc = proof.main(["--kit", tmp, "--repo-dir", tmp, "--out", out])

                self.assertEqual(rc, expected_rc)
                self.assertEqual(tuple(call_order), proof.ALL_STEP_NAMES)
                result_doc = json.loads(Path(out, "RESULT.json").read_text(encoding="utf-8"))
                self.assertEqual(result_doc["overall"], expected_overall)
                self.assertEqual(result_doc["steps"]["update_all"]["status"], update_all_status)
                self.assertEqual(result_doc["steps"]["prep_security"]["status"], "PASS")
                self.assertEqual(result_doc["steps"]["mode_all"]["status"], "PASS")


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
