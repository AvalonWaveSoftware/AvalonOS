#!/usr/bin/env python3
"""Offline tests for VM proof delivery and lifecycle handling."""
from __future__ import annotations

import ast
import collections
import concurrent.futures
import http.client
import inspect
import json
import re
import ssl
import socket
import struct
import importlib.util
import os
import sys
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("proof", Path(__file__).with_name("run-autoupdate-proof.py"))
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class U040DiagnosticTests(unittest.TestCase):
    def test_flag_and_scripts(self):
        parser = proof.build_arg_parser("kit")
        self.assertFalse(parser.parse_args([]).u040_diag)
        self.assertTrue(parser.parse_args(["--u040-diag"]).u040_diag)
        allowed = {"/usr/bin/find", "/usr/bin/head", "/usr/bin/wc", "/usr/sbin/runuser", "/usr/bin/test", "/usr/bin/timeout", "/usr/bin/dnf5", "/usr/bin/id", "/usr/bin/env", "/usr/libexec/avalonos/sc-update-list", "/usr/bin/tail", "/usr/bin/dnf5daemon-client", "/usr/sbin/getenforce", "/usr/bin/stat", "/usr/bin/namei", "/usr/bin/grep", "/usr/bin/getent", "/usr/bin/cut", "/usr/bin/rpm", "/usr/bin/journalctl", "/usr/sbin/ausearch", "/usr/bin/chmod"}
        for after in (False, True):
            body = proof.build_guest_u040_diag_script(after)
            self.assertEqual(body, proof.build_guest_u040_diag_script(after))
            marker = "UPG_DIAG2" if after else "UPG_DIAG1"
            wrapped = proof.wrap_guest_script(body, marker)
            self.assertEqual(subprocess.run(["/bin/bash", "-n"], input=wrapped, text=True, capture_output=True).returncode, 0)
            self.assertIn(marker + ".started", wrapped)
            self.assertIn(marker + ".done", wrapped)
            commands = set(re.findall(r"/usr/(?:bin|sbin|libexec/avalonos)/[a-zA-Z0-9-]+", body))
            self.assertLessEqual(commands, allowed)
            self.assertNotIn("/mnt/aosproof", body)
            self.assertNotRegex(body, r"(?:^|[;|]\s*)/?(?:usr/bin/)?cat\s")
            for line in body.splitlines():
                if "/usr/bin/dnf5 " in line or "/usr/bin/dnf5daemon-client repo" in line:
                    self.assertIn("/usr/bin/timeout 300", line)
                    self.assertIn("</dev/null", line)
            self.assertIn("printf '{}' | /usr/bin/env", body)
            self.assertIn("/usr/bin/timeout 600 /usr/libexec/avalonos/sc-update-list", body)
        self.assertNotIn("/usr/bin/chmod", proof.build_guest_u040_diag_script(False))
        self.assertIn("/usr/bin/chmod -R go+rX /var/cache/libdnf5", proof.build_guest_u040_diag_script(True))
        self.assertNotIn("diag", inspect.getsource(proof.evaluate_upgraded_040_evidence))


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
                             (proof.build_guest_updateall_plan_script('UA_PLAN'), 'UA_PLAN'),
                             (proof.build_guest_updateall_remediate_script(), 'UA_REMED'),
                             (proof.build_guest_updateall_plan_script('UA_REPLAN'), 'UA_REPLAN'),
                             (proof.build_guest_updateall_prepare_apply_script(), 'UA_PREP_APPLY'),
                             (proof.build_guest_updateall_apply_script('UA_APPLY'), 'UA_APPLY'),
                             (proof.build_guest_updateall_script(), 'UPDATE_ALL')):
            scripts.append(proof.wrap_guest_script(body, marker))
        for script in scripts:
            result = subprocess.run(['/bin/bash', '-n'], input=script, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('trap finish EXIT', script)
            self.assertNotIn('systemctl reboot', script)
            self.assertNotIn('systemctl poweroff', script)

    def test_diagnostic_sections_and_return_codes(self):
        shared = {"avc", "dnf_history"}
        mode_only = {"service_journal_verbose", "getenforce", "dnf5_log",
                     "boot_files", "kernel_install", "baseline_state"}
        for mode in ("security", "all"):
            script = proof.build_guest_mode_script(mode)
            names = set(re.findall(r"=== SECTION: ([a-z0-9_]+) ===", script))
            self.assertTrue((shared | mode_only) <= names)
            self.assertLess(script.index("=== SECTION: service_start ==="),
                            script.index("=== SECTION: service_journal_verbose ==="))
        collector = proof.build_guest_updateall_script()
        self.assertTrue(shared <= set(re.findall(r"=== SECTION: ([a-z0-9_]+) ===", collector)))
        # Stub producers so nonzero results and no audit matches are exercised offline.
        stubs = """journalctl() { return 4; }
ausearch() { echo '<no matches>'; return 1; }
dnf5() { return 7; }
getenforce() { return 3; }
ls() { return 2; }
tail() { if [ "$#" -gt 1 ]; then return 2; else /usr/bin/tail "$@"; fi; }
"""
        diagnostics = proof.build_diagnostic_sections(mode=True).replace(
            "/var/lib/avalonos", "/nonexistent-avalonos-diagnostic-test")
        result = subprocess.run(["/bin/bash"], input=stubs + diagnostics,
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        sections = proof.parse_sections(result.stdout)
        self.assertTrue((shared | mode_only) <= sections.keys())
        self.assertIn("ausearch_rc=1", sections["avc"])
        self.assertIn("audit_journal_rc=4 grep_rc=1 tail_rc=0", sections["avc"])
        self.assertIn("history_list_rc=7 head_rc=0", sections["dnf_history"])
        self.assertIn("history_info_rc=7 tail_rc=0", sections["dnf_history"])
        self.assertIn("service_journal_rc=4 tail_rc=0", sections["service_journal_verbose"])
        self.assertIn("getenforce_rc=3", sections["getenforce"])
        self.assertIn("kernel_install_rc=4 tail_rc=0", sections["kernel_install"])
        self.assertEqual(proof.evaluate_mode_evidence("all", "", True, True, 0),
                         proof.evaluate_mode_evidence("all", result.stdout, True, True, 0))
        self.assertEqual(proof.evaluate_updateall_evidence("", True, True, True),
                         proof.evaluate_updateall_evidence(result.stdout, True, True, True))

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
            self.assertIs(proof.credentials_locked(vm), True)
        with mock.patch.object(proof, 'read_proof', side_effect=['STARTED\n', 'rc=garbage\n']), \
             mock.patch.object(proof, 'screen'):
            self.assertEqual(proof.wait_done(vm, 'disk', 'PREP_A.done', 1800), (False, 'invalid script markers'))
            self.assertIs(proof.credentials_locked(vm), True)

    def test_console_ppm_classifier(self):
        bg, fg = bytes(proof.VT2_BG_RGB), bytes(proof.VT2_FG_RGB)
        hdr = b"P6\n100 10\n255\n"
        console = hdr + bg * 950 + fg * 50
        self.assertTrue(proof.is_text_console_ppm(console))
        # Blank VT (no getty text drawn yet) must not receive credentials.
        self.assertFalse(proof.is_text_console_ppm(hdr + bg * 1000))
        # Dark wallpaper / lock screen: near-black but not the VT palette.
        self.assertFalse(proof.is_text_console_ppm(hdr + b"\0\0\x0c" * 950 + b"\xff\xff\xff" * 50))
        self.assertFalse(proof.is_text_console_ppm(hdr + b"\0\0\0" * 1000))
        # Colourful desktop.
        self.assertFalse(proof.is_text_console_ppm(hdr + b"\xff\x50\x90" * 1000))
        # Background share boundary (85%) and text boundary (2 permille).
        self.assertTrue(proof.is_text_console_ppm(hdr + bg * 850 + fg * 2 + b"\xff\x00\x00" * 148))
        self.assertFalse(proof.is_text_console_ppm(hdr + bg * 849 + fg * 2 + b"\xff\x00\x00" * 149))
        self.assertFalse(proof.is_text_console_ppm(hdr + bg * 999 + fg * 1))
        for bad in (console[:-1], console + b"x", b"P6\n0 1\n255\n", b"P3\n1 1\n255\nabc",
                    b"P6\n99999 99999\n255\n", b"x" * (proof.VT2_PPM_MAX_BYTES + 1)):
            self.assertFalse(proof.is_text_console_ppm(bad))

    def test_switch_retries_before_credentials_and_fails_closed(self):
        vm = mock.Mock(tag="example")
        with mock.patch.object(proof, "vt2_console_visible", side_effect=[False, False, True]), \
             mock.patch.object(proof.time, "sleep"), mock.patch.object(proof, "log") as log:
            proof.vt2_login(vm, "user", "", auth_sudo=False)
        self.assertEqual(vm.combo.call_count, 3)
        self.assertEqual(log.call_args_list, [mock.call("vt2 switch retry 1 for example"),
                                              mock.call("vt2 switch retry 2 for example")])
        self.assertEqual(vm.method_calls, [mock.call.combo("ctrl", "alt", "f2")] * 3 +
                         [mock.call.keys(["ret"]), mock.call.line("user"), mock.call.line_secret("")])
        vm.reset_mock()
        with mock.patch.object(proof, "vt2_console_visible", return_value=False), \
             mock.patch.object(proof.time, "sleep"), mock.patch.object(proof, "log"):
            with self.assertRaisesRegex(RuntimeError, "VT2 console not reached"):
                proof.vt2_login(vm, "user", "")
        self.assertEqual(vm.combo.call_count, proof.VT2_SWITCH_ATTEMPTS)
        vm.keys.assert_not_called()
        vm.line.assert_not_called()
        vm.line_secret.assert_not_called()

    def test_console_screendump_cleanup_and_errors(self):
        with tempfile.TemporaryDirectory() as out:
            vm = mock.Mock(out=out)
            def capture(command, args):
                self.assertEqual(command, "screendump")
                self.assertEqual(args["format"], "ppm")
                Path(args["filename"]).write_bytes(b"P6\n100 10\n255\n" + bytes(proof.VT2_BG_RGB) * 950 + bytes(proof.VT2_FG_RGB) * 50)
                return {"return": {}}
            vm.ex.side_effect = capture
            self.assertTrue(proof.vt2_console_visible(vm))
            self.assertEqual(list(Path(out).iterdir()), [])
            vm.ex.side_effect = RuntimeError("QMP failure")
            with self.assertRaisesRegex(RuntimeError, "QMP failure"):
                proof.vt2_console_visible(vm)
            self.assertEqual(list(Path(out).iterdir()), [])
            vm.ex.side_effect = None
            vm.ex.return_value = {"error": {}}
            with self.assertRaisesRegex(RuntimeError, "screendump failed"):
                proof.vt2_console_visible(vm)
            self.assertEqual(list(Path(out).iterdir()), [])

    def test_downgrade_commands_require_avalonos_repo(self):
        remediation = proof.build_guest_updateall_remediate_script()
        self.assertRegex(remediation, r'(?s)--setopt=avalonos\.skip_if_unavailable=0.*?"downgrade", "--", pkg')
        prep = proof.build_guest_ar_prep_script()
        commands = [line for line in prep.splitlines() if "'downgrade', '--'," in line]
        self.assertEqual(len(commands), 2)
        for command in commands:
            self.assertIn("--setopt=avalonos.skip_if_unavailable=0", command)
        self.assertIn("'--', requested", commands[0])
        self.assertIn("'--', cand", commands[1])

    def test_sections_and_rc_fail_closed(self):
        self.assertEqual(proof.parse_rc('baseline_rc=0\n', 'baseline_rc'), 0)
        self.assertIsNone(proof.parse_rc('baseline_rc=0x\n', 'baseline_rc'))
        self.assertEqual(proof.parse_sections('=== SECTION: boot_baseline ===\nbaseline_rc=0\n')['boot_baseline'], 'baseline_rc=0')

    def _debugfs_banner(self):
        return "debugfs 1.47.3 (8-Jul-2025)\n"

    def _stat_stdout(self, kind, size):
        return (
            "Inode: 13   Type: %s    Mode:  0644   Flags: 0x80000\n"
            "Generation: 0    Version: 0x00000000:00000000\n"
            "User:     0   Group:     0   Project:     0   Size: %d\n"
            % (kind, size)
        )

    def _checksum_stderr(self):
        return (
            self._debugfs_banner()
            + "/tmp/proof.img: Block bitmap checksum does not match bitmap "
            + "while reading allocation bitmaps\n"
            + "stat: Filesystem not open\n"
        )

    def test_read_proof_classifies_absent_transient_and_oversized(self):
        banner = self._debugfs_banner()
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(list(argv))
            self.assertNotIn("-w", argv)
            self.assertEqual(kwargs.get("timeout"), proof.DEBUGFS_READ_TIMEOUT)
            request = argv[argv.index("-R") + 1]
            if request == "stat /MISSING.done":
                return subprocess.CompletedProcess(
                    argv, 0, "", banner + "/MISSING.done: File not found by ext2_lookup \n",
                )
            if request == "stat /AUTOUPDATE.done":
                return subprocess.CompletedProcess(argv, 0, "", self._checksum_stderr())
            if request == "stat /HUGE.txt":
                return subprocess.CompletedProcess(
                    argv, 0, self._stat_stdout("regular", proof.MAX_EVIDENCE_BYTES + 1), banner,
                )
            if request == "stat /DIR.txt":
                return subprocess.CompletedProcess(
                    argv, 0, self._stat_stdout("directory", 1024), banner,
                )
            if request == "stat /OK.txt":
                body = "rc=0\n"
                return subprocess.CompletedProcess(argv, 0, self._stat_stdout("regular", len(body)), banner)
            if request == "cat /OK.txt":
                # File contents may mention the checksum warning; that is not an image fault.
                return subprocess.CompletedProcess(
                    argv, 0, "rc=0\n", banner,
                )
            raise AssertionError("unexpected debugfs request %r" % request)

        with mock.patch.object(proof, "run_cmd", side_effect=fake_run):
            self.assertIsNone(proof.read_proof("img", "MISSING.done"))
            with self.assertRaises(proof.ProofImageInconsistent):
                proof.read_proof("img", "AUTOUPDATE.done")
            self.assertIsNone(proof.poll_proof("img", "AUTOUPDATE.done"))
            with self.assertRaises(ValueError):
                proof.read_proof("img", "HUGE.txt")
            with self.assertRaises(ValueError):
                proof.poll_proof("img", "HUGE.txt")
            with self.assertRaises(ValueError):
                proof.read_proof("img", "DIR.txt")
            self.assertEqual(proof.read_proof("img", "OK.txt"), "rc=0\n")
        cat_requests = [c[c.index("-R") + 1] for c in calls]
        self.assertNotIn("cat /HUGE.txt", cat_requests)
        self.assertNotIn("cat /DIR.txt", cat_requests)
        self.assertNotIn("cat /AUTOUPDATE.done", cat_requests)
        self.assertTrue(all("-w" not in c for c in calls))
        self.assertTrue(all("-c" not in c for c in calls))

    def test_read_proof_final_uses_debugfs_c_only_after_inconsistency(self):
        banner = self._debugfs_banner()
        body = "rc=0\n"

        def fake_run(argv, **kwargs):
            self.assertNotIn("-w", argv)
            request = argv[argv.index("-R") + 1]
            catastrophic = "-c" in argv
            if not catastrophic:
                return subprocess.CompletedProcess(argv, 0, "", self._checksum_stderr())
            if request.startswith("stat /"):
                return subprocess.CompletedProcess(argv, 0, self._stat_stdout("regular", len(body)), banner)
            return subprocess.CompletedProcess(argv, 0, body, banner)

        with mock.patch.object(proof, "run_cmd", side_effect=fake_run), \
             mock.patch.object(proof, "log") as log_mock:
            self.assertEqual(proof.read_proof_final("img", "AUTOUPDATE.done"), body)
        message = log_mock.call_args[0][0]
        self.assertIn("debugfs -c", message)
        self.assertIn("AUTOUPDATE.done", message)

    def test_wait_retries_transient_unreadable_then_succeeds(self):
        vm = mock.Mock()
        vm.alive.return_value = True
        reads = {"n": 0}

        def fake_read(_path, name, catastrophic=False):
            self.assertFalse(catastrophic)
            reads["n"] += 1
            if reads["n"] <= 2:
                raise proof.ProofImageInconsistent("bitmap checksum")
            if name.endswith(".started"):
                return "STARTED\n"
            return "rc=0\n"

        with mock.patch.object(proof, "read_proof", side_effect=fake_read), \
             mock.patch.object(proof.time, "monotonic", side_effect=[0, 0, 0, 0, 1]), \
             mock.patch.object(proof.time, "sleep") as sleep_mock, \
             mock.patch.object(proof, "screen") as screen:
            self.assertEqual(proof.wait_done(vm, "disk", "PREP_A.done", 1800), (True, ""))
        screen.assert_not_called()
        sleep_mock.assert_called_with(proof.PROOF_POLL_SECONDS)
        self.assertGreaterEqual(reads["n"], 3)
        self.assertIs(proof.credentials_locked(vm), False)

    def test_wait_retries_absent_marker_then_succeeds(self):
        vm = mock.Mock()
        vm.alive.return_value = True
        answers = [None, None, "STARTED\n", None, "rc=0\n"]

        def fake_read(_path, name, catastrophic=False):
            self.assertFalse(catastrophic)
            return answers.pop(0)

        with mock.patch.object(proof, "read_proof", side_effect=fake_read), \
             mock.patch.object(proof.time, "monotonic", side_effect=[0, 0, 0, 0, 1, 2]), \
             mock.patch.object(proof.time, "sleep") as sleep_mock, \
             mock.patch.object(proof, "screen"):
            self.assertEqual(proof.wait_done(vm, "disk", "PREP_A.done", 1800), (True, ""))
        self.assertEqual(answers, [])
        self.assertGreaterEqual(sleep_mock.call_count, 1)
        sleep_mock.assert_called_with(proof.PROOF_POLL_SECONDS)
        self.assertIs(proof.credentials_locked(vm), False)

    def test_wait_oversized_marker_fails_without_polling_out(self):
        vm = mock.Mock()
        vm.alive.return_value = True

        def fake_read(_path, name, catastrophic=False):
            if name.endswith(".started"):
                return "STARTED\n"
            raise ValueError("invalid or oversized proof file %s" % name)

        with mock.patch.object(proof, "read_proof", side_effect=fake_read), \
             mock.patch.object(proof.time, "monotonic", return_value=0), \
             mock.patch.object(proof.time, "sleep") as sleep_mock, \
             mock.patch.object(proof, "screen"):
            with self.assertRaises(ValueError):
                proof.wait_done(vm, "disk", "AUTOUPDATE.done", 1800)
        sleep_mock.assert_not_called()
        self.assertIs(proof.credentials_locked(vm), False)

    def test_wait_times_out_while_image_stays_unreadable(self):
        vm = mock.Mock()
        vm.alive.return_value = True

        def fake_read(_path, name, catastrophic=False):
            if name.endswith(".started"):
                return "STARTED\n"
            raise proof.ProofImageInconsistent("bitmap checksum")

        with mock.patch.object(proof, "read_proof", side_effect=fake_read), \
             mock.patch.object(proof.time, "monotonic", side_effect=[0, 0, 0, 0, 1801]), \
             mock.patch.object(proof.time, "sleep") as sleep_mock, \
             mock.patch.object(proof, "screen") as screen:
            self.assertEqual(
                proof.wait_done(vm, "disk", "AUTOUPDATE.done", 1800),
                (False, "timed out after 1800s waiting for AUTOUPDATE.done"),
            )
        screen.assert_called_once()
        sleep_mock.assert_called_with(proof.PROOF_POLL_SECONDS)
        self.assertIs(proof.credentials_locked(vm), True)

    def test_guest_finish_syncs_proof_mount_around_done_marker(self):
        wrapped = proof.wrap_guest_script("printf 'evidence\\n' > \"$P/COLLECT.txt\"\n", "COLLECT")
        finish = wrapped.split("trap finish EXIT", 1)[0]
        pre, post = finish.split("COLLECT.done", 1)
        self.assertIn("sync || rc=1", pre)
        self.assertIn('sync -f "$P" || rc=1', pre)
        self.assertIn("sync || rc=1", post)
        self.assertIn('sync -f "$P" || rc=1', post)
        with tempfile.TemporaryDirectory() as temp:
            script = wrapped.replace("P=/mnt/aosproof", "P=" + temp)
            script = script.replace("sync || rc=1", "printf 'sync\\n' >> \"$P/order\"")
            script = script.replace('sync -f "$P" || rc=1', "printf 'syncf\\n' >> \"$P/order\"")
            script = script.replace(
                "printf 'rc=%s\\n' \"$rc\" > \"$P/COLLECT.done\" || rc=1",
                "printf 'done\\n' >> \"$P/order\"\nprintf 'rc=%s\\n' \"$rc\" > \"$P/COLLECT.done\" || rc=1",
            )
            result = subprocess.run(["/bin/bash"], input=script, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Path(temp, "order").read_text(encoding="utf-8"), "sync\nsyncf\ndone\nsync\nsyncf\n")
            self.assertEqual(Path(temp, "COLLECT.done").read_text(encoding="utf-8"), "rc=0\n")

    def test_diagnostic_ausearch_and_baseline_are_byte_capped(self):
        self.assertLessEqual(
            proof.DIAG_AUSEARCH_CAP + 2 * proof.DIAG_BASELINE_CAP,
            proof.MAX_EVIDENCE_BYTES,
        )
        mode = proof.build_diagnostic_sections(mode=True)
        shared = proof.build_diagnostic_sections(mode=False)
        self.assertIn("head -c %d" % proof.DIAG_AUSEARCH_CAP, mode)
        self.assertIn("head -c %d" % proof.DIAG_AUSEARCH_CAP, shared)
        self.assertIn("head -c %d" % proof.DIAG_BASELINE_CAP, mode)
        self.assertNotIn("cat --", mode)
        with tempfile.TemporaryDirectory() as temp:
            alarm = Path(temp, "boot-baseline.alarm")
            alarm.write_bytes(b"B" * (proof.DIAG_BASELINE_CAP + 5000))
            script = (
                "ausearch() { printf '%s'; return 1; }\n" % ("A" * (proof.DIAG_AUSEARCH_CAP + 4000))
                + "journalctl() { return 0; }\n"
                + "dnf5() { return 0; }\n"
                + "getenforce() { echo Enforcing; return 0; }\n"
                + "ls() { return 0; }\n"
                + mode.replace("/var/lib/avalonos", temp)
            )
            result = subprocess.run(["/bin/bash"], input=script, text=True, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            sections = proof.parse_sections(result.stdout)
            self.assertEqual(sections["avc"].count("A"), proof.DIAG_AUSEARCH_CAP)
            avc_lines = sections["avc"].splitlines()
            self.assertTrue(
                "ausearch_rc=1 head_rc=0" in avc_lines or "ausearch_rc=141 head_rc=0" in avc_lines,
                avc_lines[-3:],
            )
            self.assertEqual(sections["baseline_state"].count("B"), proof.DIAG_BASELINE_CAP)
            self.assertIn("baseline_file_rc=0", sections["baseline_state"].splitlines())
            self.assertLess(len(result.stdout.encode("utf-8")), proof.MAX_EVIDENCE_BYTES)

    def test_diagnostic_bounds_symlinks_and_real_rcs(self):
        # B22: total worst-case diagnostic cap stays well under MAX_EVIDENCE_BYTES.
        self.assertLess(
            proof.DIAG_AUSEARCH_CAP + 2 * proof.DIAG_BASELINE_CAP + 11 * proof.DIAG_SECTION_CAP,
            proof.MAX_EVIDENCE_BYTES,
        )
        mode = proof.build_diagnostic_sections(mode=True)
        with tempfile.TemporaryDirectory() as temp:
            secret_target = Path(temp, "outside-target.txt")
            secret_target.write_text("DO_NOT_FOLLOW_SYMLINK_CONTENT\n", encoding="utf-8")
            alarm_link = Path(temp, "boot-baseline.alarm")
            alarm_link.symlink_to(secret_target)
            unreconciled = Path(temp, "boot-baseline.unreconciled")
            unreconciled.write_text("unreconciled-body\n", encoding="utf-8")
            dnf_log = Path(temp, "dnf5.log")
            dnf_log.write_bytes(b"L" * (proof.DIAG_SECTION_CAP + 8000))
            big = "X" * (proof.DIAG_SECTION_CAP + 8000)
            script = (
                "ausearch() { printf '%%s' '%s'; return 1; }\n" % ("A" * (proof.DIAG_AUSEARCH_CAP + 4000))
                + "journalctl() { printf 'avc %%s\\n' '%s'; return 0; }\n" % big
                + "dnf5() { printf '%%s' '%s'; return 0; }\n" % big
                + "getenforce() { printf '%%s' '%s'; return 0; }\n" % big
                + "ls() { if [ \"$1\" = '-la' ]; then printf '%%s' '%s'; else /usr/bin/ls \"$@\"; fi; return 0; }\n" % big
                + "head() { for a in \"$@\"; do case \"$a\" in *boot-baseline.unreconciled) echo 'head: simulated read error' >&2; return 1 ;; esac; done; /usr/bin/head \"$@\"; }\n"
                + mode.replace("/var/lib/avalonos", temp).replace("/var/log/dnf5.log", str(dnf_log))
            )
            result = subprocess.run(["/bin/bash"], input=script, text=True, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertLess(len(result.stdout.encode("utf-8")), proof.MAX_EVIDENCE_BYTES)
            sections = proof.parse_sections(result.stdout)
            # B25: ausearch_rc is on its own line after truncated output (rc 1 or SIGPIPE 141).
            avc_lines = sections["avc"].splitlines()
            self.assertTrue(
                "ausearch_rc=1 head_rc=0" in avc_lines or "ausearch_rc=141 head_rc=0" in avc_lines,
                avc_lines[-3:],
            )
            # B22: every flooded diagnostic section stays bounded.
            self.assertLessEqual(sections["boot_files"].count("X"), proof.DIAG_SECTION_CAP)
            self.assertLessEqual(sections["getenforce"].count("X"), proof.DIAG_SECTION_CAP)
            self.assertLessEqual(sections["dnf5_log"].count("L"), proof.DIAG_SECTION_CAP)
            self.assertLessEqual(sections["service_journal_verbose"].count("X"), proof.DIAG_SECTION_CAP)
            self.assertLessEqual(sections["kernel_install"].count("X"), proof.DIAG_SECTION_CAP)
            # B22: symlink baseline file is never dereferenced.
            self.assertIn("file=%s symlink" % alarm_link, sections["baseline_state"])
            self.assertNotIn("DO_NOT_FOLLOW_SYMLINK_CONTENT", sections["baseline_state"])
            # B26: nonzero head exit status is recorded, not clobbered by echo.
            self.assertIn("baseline_file_rc=1", sections["baseline_state"].splitlines())

    def test_read_proof_fast_symlink_stdout_does_not_bypass_type_check(self):
        # B25: lookup and checksum errors come from debugfs stderr, never stat stdout.
        banner = self._debugfs_banner()
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(list(argv))
            request = argv[argv.index("-R") + 1]
            if request == "stat /SYMLINK_NF.txt":
                out = self._stat_stdout("symlink", 29) + 'Fast link dest: "File not found by ext2_lookup"\n'
                return subprocess.CompletedProcess(argv, 0, out, banner)
            if request == "stat /SYMLINK_CSUM.txt":
                out = (
                    self._stat_stdout("symlink", 43)
                    + 'Fast link dest: "Block bitmap checksum does not match bitmap"\n'
                )
                return subprocess.CompletedProcess(argv, 0, out, banner)
            raise AssertionError("unexpected debugfs request %r" % request)

        with mock.patch.object(proof, "run_cmd", side_effect=fake_run):
            with self.assertRaises(ValueError):
                proof.read_proof("img", "SYMLINK_NF.txt")
            with self.assertRaises(ValueError):
                proof.read_proof("img", "SYMLINK_CSUM.txt")
        self.assertTrue(all(not c[c.index("-R") + 1].startswith("cat ") for c in calls))

    def test_gitignore_ignores_vm_pycache_and_pyc(self):
        # P-I115: keep compiled bytecode ignored.
        gitignore = Path(__file__).resolve().parents[2] / ".gitignore"
        lines = [ln.strip() for ln in gitignore.read_text(encoding="utf-8").splitlines()]
        self.assertIn("testing/vm/__pycache__/", lines)
        self.assertIn("*.pyc", lines)

    def test_live_debugfs_checksum_mismatch_retries_and_catastrophic_fallback(self):
        if not (os.path.isfile(proof.DEBUGFS) and os.access(proof.DEBUGFS, os.X_OK)
                and os.path.isfile(proof.MKE2FS) and os.access(proof.MKE2FS, os.X_OK)):
            self.skipTest("debugfs or mke2fs is not installed")
        with tempfile.TemporaryDirectory() as temp:
            img = os.path.join(temp, "proof.img")
            body = os.path.join(temp, "body")
            Path(body).write_text("rc=0\n", encoding="ascii")
            with open(img, "wb") as fh:
                fh.truncate(8 * 1024 * 1024)
            subprocess.run([proof.MKE2FS, "-q", "-t", "ext4", "-L", "AOSPROOF", "-O", "metadata_csum", img], check=True)
            subprocess.run([proof.DEBUGFS, "-w", "-R", "write %s /AUTOUPDATE.done" % body, img], check=True, capture_output=True, text=True)
            subprocess.run([proof.DEBUGFS, "-w", "-R", "mkdir /NOTREG", img], check=True, capture_output=True, text=True)
            subprocess.run(
                [proof.DEBUGFS, "-w", "-R", 'symlink /SYMLINK_NF "File not found by ext2_lookup"', img],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                [proof.DEBUGFS, "-w", "-R", 'symlink /SYMLINK_CSUM "Block bitmap checksum does not match bitmap"', img],
                check=True, capture_output=True, text=True,
            )
            self.assertEqual(proof.read_proof(img, "AUTOUPDATE.done"), "rc=0\n")
            self.assertIsNone(proof.read_proof(img, "NOTYET.done"))
            with self.assertRaises(ValueError):
                proof.read_proof(img, "NOTREG")
            with self.assertRaises(ValueError):
                proof.read_proof(img, "SYMLINK_NF")
            with self.assertRaises(ValueError):
                proof.read_proof(img, "SYMLINK_CSUM")
            with mock.patch.object(proof, "log") as clean_log:
                self.assertEqual(proof.read_proof_final(img, "AUTOUPDATE.done"), "rc=0\n")
            self.assertFalse(any("debugfs -c" in str(call) for call in clean_log.call_args_list))
            stats = subprocess.run([proof.DEBUGFS, "-R", "stats", img], capture_output=True, text=True, check=True)
            block_size = int(re.search(r"Block size:\s+([0-9]+)", stats.stdout).group(1))
            bitmap_at = int(re.search(r"block bitmap at ([0-9]+)", stats.stdout).group(1))
            image = bytearray(Path(img).read_bytes())
            image[bitmap_at * block_size + 16] ^= 0xFF
            Path(img).write_bytes(image)
            with self.assertRaises(proof.ProofImageInconsistent):
                proof.read_proof(img, "AUTOUPDATE.done")
            self.assertIsNone(proof.poll_proof(img, "AUTOUPDATE.done"))
            with mock.patch.object(proof, "log") as fallback_log:
                self.assertEqual(proof.read_proof_final(img, "AUTOUPDATE.done"), "rc=0\n")
            self.assertIn("debugfs -c", fallback_log.call_args[0][0])
            self.assertIsNone(proof.read_proof(img, "NOTYET.done", True))


class UpdateAllEvidenceTests(unittest.TestCase):
    def sample_transcript(self, action_id=None, *, include_password=True, include_plan=True,
                          include_replan=False, include_apply=True):
        aid = proof.UPDATEALL_POLKIT_ACTION if action_id is None else action_id
        body = (
            "==== AUTHENTICATING FOR %s ====\n"
            "Apply ALL available updates (system components and apps)\n"
            "Authenticating as: qa\n"
            % aid
        )
        if include_password:
            body += "Password: \n==== AUTHENTICATION COMPLETE ===="
        parts = []
        if include_plan:
            parts.append("--- UA_PLAN ---\n" + body)
        if include_replan:
            parts.append("--- UA_REPLAN ---\n" + body)
        if include_apply:
            parts.append("--- UA_APPLY ---\n" + body)
        return "\n".join(parts)

    def evidence(self, *, stock=1, post_remed=None, scan=1, fixture="none",
                 update_scan="warn", history=True, history_before=0,
                 history_after=1, history_plan=None, history_scan=None,
                 plan_prompt_state="prompt_seen", replan_prompt_state="not_run",
                 apply_prompt_state="prompt_seen", prompt_transcript=None,
                 changed=False):
        before = "12345678-1234-1234-1234-123456789abc"
        after = "aaaaaaaa-1234-1234-1234-123456789abc" if changed else before
        if post_remed is None:
            post_remed = stock
        plan_detail = {
            "rpm": [{"name": "tzdata", "nevra": "tzdata-2026a-1.fc44.noarch",
                     "arch": "noarch", "repo": "updates", "action": "upgrade"}],
            "flatpak": [],
            "sources": {"updates": 1},
            "third_party": [],
            "components": 1,
        }
        outcome = {
            "rpm": {"updated": 1, "failed": 0},
            "flatpak": {"updated": 0, "failed": 0},
            "scan": update_scan,
        }
        hist_outcome = dict(outcome)
        if history_scan is not None:
            hist_outcome["scan"] = history_scan
        hist_entry = {
            "verb": "update-all",
            "uid": 1000,
            "plan": plan_detail if history_plan is None else history_plan,
            "result": "ok",
            "outcome": hist_outcome,
        }
        if prompt_transcript is None:
            prompt_transcript = self.sample_transcript(
                include_replan=(replan_prompt_state != "not_run"),
            )
        sections = {
            "stock_dnf_config_scan": "scan_rc=%d" % stock,
            "scan_after_remediation": "scan_rc=%d" % post_remed,
            "dnf_config_scan": "scan_rc=%d" % scan,
            "fixture": fixture,
            "pkexec_prompt": (
                "plan_prompt_state=%s\n"
                "replan_prompt_state=%s\n"
                "apply_prompt_state=%s" % (plan_prompt_state, replan_prompt_state, apply_prompt_state)
            ),
            "prompt_transcript": prompt_transcript,
            "plan_rc": "plan_rc=0",
            "plan_json": json.dumps({"type": "result", "ok": True, "code": "ok", "detail": plan_detail}),
            "update_rc": "update_rc=0",
            "update_json": (
                '{"type":"progress","msg":"Checking the reviewed updates"}\n'
                + json.dumps({"type": "result", "ok": True, "code": "ok", "detail": outcome})
            ),
            "history_before": "history_count_before=%d" % history_before,
            "history_after": "history_count_after=%d" % history_after,
            "history_tail": json.dumps(hist_entry) if history else "",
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
        fixture = proof.UPDATEALL_FIXTURE_HEADER
        self.assertTrue(all(evaluate(self.evidence(stock=0, post_remed=0, fixture=fixture), True, True, True).values()))
        self.assertFalse(all(evaluate(self.evidence(stock=0, post_remed=0), True, True, True).values()))

        # High 2: detail.scan == "pass" with stock rc 1 must FAIL the scan warning check.
        pass_with_stock1 = evaluate(self.evidence(stock=1, scan=1, update_scan="pass"), True, True, True)
        self.assertFalse(pass_with_stock1["scan warning rc 1"])
        self.assertFalse(pass_with_stock1["update-all rc 0 and JSON ok"])
        self.assertFalse(all(pass_with_stock1.values()))

        # High 2: detail.scan == "pass" with forced fixture must also FAIL.
        pass_with_fixture = evaluate(
            self.evidence(stock=0, post_remed=0, scan=1, fixture=fixture, update_scan="pass"),
            True, True, True,
        )
        self.assertFalse(pass_with_fixture["scan warning rc 1"])

        # High 2: history must have exactly one new record bound to this plan and warn outcome.
        stale_hist = evaluate(self.evidence(history_before=1, history_after=1), True, True, True)
        self.assertFalse(stale_hist["history update-all result ok"])
        extra_hist = evaluate(self.evidence(history_before=0, history_after=2), True, True, True)
        self.assertFalse(extra_hist["history update-all result ok"])
        wrong_plan = evaluate(self.evidence(history_plan={"rpm": [], "flatpak": []}), True, True, True)
        self.assertFalse(wrong_plan["history update-all result ok"])
        wrong_hist_scan = evaluate(self.evidence(history_scan="pass"), True, True, True)
        self.assertFalse(wrong_hist_scan["history update-all result ok"])

        # High 3: initial stock rc 2 must FAIL even if later scans returned 1.
        stock2_ev = evaluate(self.evidence(stock=2, post_remed=1, scan=1), True, True, True)
        self.assertFalse(stock2_ev["initial stock scan pass or warn"])
        self.assertFalse(stock2_ev["stock scan and fixture recorded"])
        post_remed2_ev = evaluate(self.evidence(stock=1, post_remed=2, scan=1), True, True, True)
        self.assertFalse(post_remed2_ev["post-remediation scan pass or warn"])

        # High 1 (r12): missing/wrong polkit prompt or transcript must fail closed even if screenshot flag is True.
        no_prompt_ev = evaluate(self.evidence(apply_prompt_state="no_prompt"), True, True, True)
        self.assertFalse(no_prompt_ev["pkexec prompt screendump"])
        self.assertFalse(no_prompt_ev["pkexec prompt transcript verified"])

        empty_tr_ev = evaluate(self.evidence(prompt_transcript=""), True, True, True)
        self.assertFalse(empty_tr_ev["pkexec prompt transcript verified"])
        self.assertFalse(empty_tr_ev["pkexec prompt screendump"])

        wrong_action_tr = self.sample_transcript(action_id="org.freedesktop.policykit.exec")
        wrong_action_ev = evaluate(self.evidence(prompt_transcript=wrong_action_tr), True, True, True)
        self.assertFalse(wrong_action_ev["pkexec prompt transcript verified"])
        self.assertFalse(wrong_action_ev["pkexec prompt screendump"])

        no_pw_tr = self.sample_transcript(include_password=False)
        no_pw_ev = evaluate(self.evidence(prompt_transcript=no_pw_tr), True, True, True)
        self.assertFalse(no_pw_ev["pkexec prompt transcript verified"])
        self.assertFalse(no_pw_ev["pkexec prompt screendump"])

        no_plan_tr = self.sample_transcript(include_plan=False)
        no_plan_ev = evaluate(self.evidence(prompt_transcript=no_plan_tr), True, True, True)
        self.assertFalse(no_plan_ev["pkexec prompt transcript verified"])

        # Medium 2: throwaway cleanup failure must FAIL the cleanup check.
        bad_cleanup = evaluate(self.evidence(), True, True, True, cleanup_ok=False)
        self.assertFalse(bad_cleanup["throwaway disk/VARS cleaned up"])
        self.assertFalse(all(bad_cleanup.values()))

    def test_generated_updateall_scripts_syntax_path_quoting_and_no_reboot(self):
        builders = (
            (proof.build_guest_updateall_pre_script(), "UA_PRE"),
            (proof.build_guest_updateall_plan_script("UA_PLAN"), "UA_PLAN"),
            (proof.build_guest_updateall_remediate_script(), "UA_REMED"),
            (proof.build_guest_updateall_plan_script("UA_REPLAN"), "UA_REPLAN"),
            (proof.build_guest_updateall_prepare_apply_script(), "UA_PREP_APPLY"),
            (proof.build_guest_updateall_apply_script("UA_APPLY"), "UA_APPLY"),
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

        # High (r12): guest PTY driver compiles cleanly, is ASCII, uses stdlib pty/os/select only, no shell/subprocess/eval/pgrep.
        driver_src = proof.build_guest_pkexec_pty_driver()
        driver_src.encode("ascii")
        compile(driver_src, "pkexec-pty-driver.py", "exec")
        # One shared helper source: the guest driver embeds the host functions.
        for fn in (
            proof.normalize_transcript_line,
            proof.polkit_banner_action,
            proof.check_prompt,
        ):
            self.assertEqual(driver_src.count("def %s(" % fn.__name__), 1)
            self.assertIn(inspect.getsource(fn), driver_src)
        self.assertIn("import pty", driver_src)
        self.assertIn("import select", driver_src)
        self.assertIn("os.execve(", driver_src)
        self.assertNotIn("shell=True", driver_src)
        self.assertNotIn("import subprocess", driver_src)
        self.assertNotIn("pgrep", driver_src)
        self.assertNotIn("eval(", driver_src)
        for forbidden in ("reboot", "shutdown", "poweroff", "halt", "kexec"):
            self.assertIsNone(re.search(r"\b%s\b" % forbidden, driver_src.lower()))

        # High (r12): pkexec scripts use the guest PTY driver instead of pgrep process polling.
        for script, marker in (
            (proof.build_guest_updateall_plan_script("UA_PLAN"), "UA_PLAN"),
            (proof.build_guest_updateall_plan_script("UA_REPLAN"), "UA_REPLAN"),
            (proof.build_guest_updateall_apply_script("UA_APPLY"), "UA_APPLY"),
        ):
            self.assertNotIn("pgrep", script)
            self.assertIn('/usr/bin/python3 "$P/pkexec-pty-driver.py"', script)
            self.assertIn('--action-id "%s"' % proof.UPDATEALL_POLKIT_ACTION, script)
            self.assertIn('"$P/%s.pw"' % marker, script)
            self.assertIn('"$P/%s.waiting"' % marker, script)
            self.assertIn('"$P/%s.noprompt"' % marker, script)
            self.assertIn('"$P/%s.prompt"' % marker, script)
            self.assertIn('"$P/%s.transcript"' % marker, script)
            self.assertIn("--prompt-timeout 60", script)
            self.assertIn("--wait-ack", script)
            self.assertIn('-- /usr/bin/pkexec "%s"' % proof.SC_UPDATE_ALL_BIN, script)

        pre_script = proof.build_guest_updateall_pre_script()
        self.assertIn("chown qa:qa", pre_script)
        self.assertIn("chmod 0600", pre_script)
        self.assertIn("pkexec-pty-driver.py", pre_script)

        # High 3: prepare-apply never overwrites initial UA_STOCK_SCAN.* files.
        prep_apply = proof.build_guest_updateall_prepare_apply_script()
        self.assertNotIn('> "$P/UA_STOCK_SCAN.out"', prep_apply)
        self.assertNotIn('> "$P/UA_STOCK_SCAN.rc"', prep_apply)
        self.assertIn('> "$P/UA_PRE_APPLY_SCAN.out"', prep_apply)
        self.assertIn('> "$P/UA_PRE_APPLY_SCAN.rc"', prep_apply)
        self.assertIn('> "$P/UA_HISTORY_BEFORE.count"', prep_apply)

        collector = proof.build_guest_updateall_script()
        for pwf in proof.UPDATEALL_PW_FILES:
            self.assertIn('"$P/%s"' % pwf, collector)
        for section in (
            "boot_id_before", "list_boots_before", "stock_dnf_config_scan",
            "scan_after_remediation", "fixture", "dnf_config_scan", "pkexec_prompt",
            "prompt_transcript", "plan_rc", "plan_json", "plan_stderr", "plan_packages",
            "update_rc", "update_json", "update_stderr",
            "history_before", "history_after", "history_tail",
            "journal", "boot_id_after", "list_boots_after",
            "needs_restarting", "boot_baseline",
        ):
            self.assertIn("=== SECTION: %s ===" % section, collector)

    def test_run_guest_pkexec_screenshots_at_waiting_and_never_types_password(self):
        # Case 1: waiting marker appears -> screenshot AFTER waiting, then non-secret ret ack AFTER screenshot, NEVER line_secret.
        events: list[str] = []
        vm = mock.Mock()
        vm.alive.return_value = True
        vm.shot.side_effect = lambda p: (events.append("shot"), True)[1]
        vm.keys.side_effect = lambda ks: events.append("keys:" + ",".join(ks))

        waiting_polls = {"n": 0}
        def read_waiting(_proof, name):
            if name == "UA_APPLY.started":
                return "STARTED\n"
            if name == "UA_APPLY.waiting":
                waiting_polls["n"] += 1
                if waiting_polls["n"] >= 2:
                    if "waiting" not in events:
                        events.append("waiting")
                    return "WAITING\n"
                return None
            return None

        with mock.patch.object(proof, "read_proof", side_effect=read_waiting), \
             mock.patch.object(proof, "wait_done", return_value=(True, "")), \
             mock.patch.object(proof.time, "sleep"):
            got, err, shot_ok, prompt_seen = proof.run_guest_pkexec(
                vm, "proof", "updateall-apply.sh", "UA_APPLY.done", 60,
                prompt_png="/tmp/prompt.png",
            )
        self.assertEqual((got, err, shot_ok, prompt_seen), (True, "", True, True))
        self.assertEqual(events, ["waiting", "shot", "keys:ret"])
        vm.line_secret.assert_not_called()

        # Case 2: NO_PROMPT marker -> neither screenshot nor ack nor password is sent.
        vm2 = mock.Mock()
        vm2.alive.return_value = True
        def read_noprompt(_proof, name):
            if name == "UA_APPLY.started":
                return "STARTED\n"
            if name == "UA_APPLY.noprompt":
                return "NO_PROMPT\n"
            return None
        with mock.patch.object(proof, "read_proof", side_effect=read_noprompt), \
             mock.patch.object(proof, "wait_done", return_value=(True, "")), \
             mock.patch.object(proof.time, "sleep"):
            got, err, shot_ok, prompt_seen = proof.run_guest_pkexec(
                vm2, "proof", "updateall-apply.sh", "UA_APPLY.done", 60,
                prompt_png="/tmp/prompt.png",
            )
        self.assertEqual((got, err, shot_ok, prompt_seen), (True, "", False, False))
        vm2.shot.assert_not_called()
        vm2.keys.assert_not_called()
        vm2.line_secret.assert_not_called()

        # Case 3: waiting marker disappears during screenshot -> ack NOT sent, prompt_seen=False.
        vm3 = mock.Mock()
        vm3.alive.return_value = True
        vm3.shot.return_value = True
        waiting_calls = {"n": 0}
        def read_race(_proof, name):
            if name == "UA_APPLY.started":
                return "STARTED\n"
            if name == "UA_APPLY.waiting":
                waiting_calls["n"] += 1
                # Present during poll (1) and pre-shot check (2), gone before post-shot check (3).
                return "WAITING\n" if waiting_calls["n"] <= 2 else None
            return None
        with mock.patch.object(proof, "read_proof", side_effect=read_race), \
             mock.patch.object(proof, "wait_done", return_value=(True, "")), \
             mock.patch.object(proof.time, "sleep"):
            got, err, shot_ok, prompt_seen = proof.run_guest_pkexec(
                vm3, "proof", "updateall-apply.sh", "UA_APPLY.done", 60,
                prompt_png="/tmp/prompt.png",
            )
        self.assertEqual((got, err, shot_ok, prompt_seen), (True, "", False, False))
        vm3.keys.assert_not_called()
        vm3.line_secret.assert_not_called()

        # Case 4: prompt wait deadline expires without marker -> neither screenshot nor ack sent.
        vm4 = mock.Mock()
        vm4.alive.return_value = True
        mono_vals = iter([0.0, 0.0, 0.0, 80.0])
        with mock.patch.object(proof, "read_proof", side_effect=lambda _p, n: "STARTED\n" if n.endswith(".started") else None), \
             mock.patch.object(proof, "wait_done", return_value=(True, "")), \
             mock.patch.object(proof.time, "monotonic", side_effect=lambda: next(mono_vals, 100.0)), \
             mock.patch.object(proof.time, "sleep"):
            got, err, shot_ok, prompt_seen = proof.run_guest_pkexec(
                vm4, "proof", "updateall-apply.sh", "UA_APPLY.done", 60,
                prompt_png="/tmp/prompt.png", prompt_wait_timeout=75,
            )
        self.assertEqual((got, err, shot_ok, prompt_seen), (True, "", False, False))
        vm4.shot.assert_not_called()
        vm4.keys.assert_not_called()
        vm4.line_secret.assert_not_called()

    def _write_driver_and_req(self, tmp_path: Path, pw_text: str, pw_mode: int = 0o600):
        driver = tmp_path / "pkexec-pty-driver.py"
        driver.write_text(proof.build_guest_pkexec_pty_driver(), encoding="ascii")
        driver.chmod(0o644)
        pw_file = tmp_path / "UA_APPLY.pw"
        pw_file.write_text(pw_text + "\n", encoding="utf-8")
        pw_file.chmod(pw_mode)
        req_file = tmp_path / "UA_PLAN_REQ.json"
        req_file.write_text('{"rpm":[{"name":"tzdata"}],"flatpak":[]}', encoding="utf-8")
        return driver, pw_file, req_file

    def _driver_cmd(self, driver: Path, tmp_path: Path, fake_pkexec: Path, *,
                    wait_ack: bool = False, prompt_timeout: float = 5.0,
                    ack_timeout: float = 5.0, exec_timeout: float = 10.0):
        argv = [
            "/usr/bin/python3", str(driver),
            "--action-id", proof.UPDATEALL_POLKIT_ACTION,
            "--pw-file", str(tmp_path / "UA_APPLY.pw"),
            "--req-file", str(tmp_path / "UA_PLAN_REQ.json"),
            "--out-file", str(tmp_path / "UA_APPLY.out"),
            "--err-file", str(tmp_path / "UA_APPLY.err"),
            "--waiting-file", str(tmp_path / "UA_APPLY.waiting"),
            "--noprompt-file", str(tmp_path / "UA_APPLY.noprompt"),
            "--prompt-file", str(tmp_path / "UA_APPLY.prompt"),
            "--prompt-key", "apply_prompt_state",
            "--transcript-file", str(tmp_path / "UA_APPLY.transcript"),
            "--prompt-timeout", str(prompt_timeout),
            "--ack-timeout", str(ack_timeout),
            "--exec-timeout", str(exec_timeout),
        ]
        if wait_ack:
            argv.append("--wait-ack")
        argv.extend(["--", str(fake_pkexec), "/usr/libexec/avalonos/sc-update-all", "update-all"])
        return argv

    def test_pty_driver_happy_path_waiting_ack_stdin_json_and_pw_deletion(self):
        secret = "ThrowAwayTestPw#42!"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret)
            waiting_file = t / "UA_APPLY.waiting"
            pw_seen_file = t / "pw_seen.txt"
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text(
                "#!/usr/bin/python3\n"
                "import json, os, sys, termios\n"
                "req = sys.stdin.read()\n"
                "with open('/dev/tty', 'r+b', buffering=0) as tty:\n"
                "    tty.write(b'==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\\n')\n"
                "    tty.write(b'Apply ALL available updates (system components and apps)\\n')\n"
                "    tty.write(b'Authenticating as: qa\\n')\n"
                "    tty.write(b'Password: ')\n"
                "    old = termios.tcgetattr(tty.fileno())\n"
                "    noecho = list(old)\n"
                "    noecho[3] = noecho[3] & ~termios.ECHO\n"
                "    termios.tcsetattr(tty.fileno(), termios.TCSANOW, noecho)\n"
                "    try:\n"
                "        line = tty.readline().decode('utf-8').strip()\n"
                "    finally:\n"
                "        termios.tcsetattr(tty.fileno(), termios.TCSANOW, old)\n"
                "    waiting_still_present = os.path.exists(%r)\n"
                "    with open(%r, 'w', encoding='utf-8') as fh:\n"
                "        fh.write('got_pw=' + str(line == %r) + '\\n')\n"
                "    tty.write(b'\\n==== AUTHENTICATION COMPLETE ====\\n')\n"
                "print(json.dumps({'type':'result','ok':True,'code':'ok','stdin':json.loads(req),"
                "'pw_ok': line == %r, 'waiting_removed_before_pw': not waiting_still_present,"
                "'argv': sys.argv[1:]}))\n"
                % (str(waiting_file), str(pw_seen_file), secret, secret),
                encoding="utf-8",
            )
            fake_pkexec.chmod(0o755)
            cmd = self._driver_cmd(driver, t, fake_pkexec, wait_ack=True)
            with subprocess.Popen(
                cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            ) as proc:
                saw_waiting = False
                for _ in range(100):
                    if waiting_file.is_file():
                        saw_waiting = waiting_file.read_text(encoding="utf-8") == "WAITING\n"
                        # Password file must already be deleted right after driver read it,
                        # and password must NOT have been written to pkexec while waiting.
                        self.assertFalse(pw_file.exists())
                        self.assertFalse(pw_seen_file.exists())
                        assert proc.stdin is not None
                        proc.stdin.write("\n")
                        proc.stdin.flush()
                        break
                    if proc.poll() is not None:
                        break
                    proof.time.sleep(0.05)
                stdout, stderr = proc.communicate(timeout=10)
                rc = proc.returncode
            self.assertEqual(rc, 0, stderr or stdout)
            self.assertTrue(saw_waiting)
            self.assertFalse(waiting_file.exists())
            self.assertFalse(pw_file.exists())
            self.assertFalse((t / "UA_APPLY.noprompt").exists())
            self.assertEqual((t / "UA_APPLY.prompt").read_text(encoding="utf-8"), "apply_prompt_state=prompt_seen\n")
            out_obj = json.loads((t / "UA_APPLY.out").read_text(encoding="utf-8"))
            self.assertTrue(out_obj["pw_ok"])
            self.assertTrue(out_obj["waiting_removed_before_pw"])
            self.assertEqual(out_obj["stdin"], {"rpm": [{"name": "tzdata"}], "flatpak": []})
            self.assertEqual(out_obj["argv"], ["/usr/libexec/avalonos/sc-update-all", "update-all"])
            transcript = (t / "UA_APPLY.transcript").read_text(encoding="utf-8")
            self.assertTrue(proof.validate_prompt_transcript(transcript, proof.UPDATEALL_POLKIT_ACTION))
            self.assertNotIn(secret, transcript)
            self.assertNotIn(secret, stdout)
            self.assertNotIn(secret, stderr)

    def test_pty_driver_refuses_wrong_action_and_does_not_write_password(self):
        secret = "NeverSendThisPw!"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret)
            got_input = t / "got_input"
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text(
                "#!/usr/bin/python3\n"
                "import select\n"
                "with open('/dev/tty', 'r+b', buffering=0) as tty:\n"
                "    tty.write(b'==== AUTHENTICATING FOR org.freedesktop.policykit.exec ====\\n')\n"
                "    tty.write(b'Authenticating as: qa\\nPassword: ')\n"
                "    r, _, _ = select.select([tty.fileno()], [], [], 5.0)\n"
                "    if r:\n"
                "        data = tty.read(64)\n"
                "        if data and data != b'\\x03':\n"
                "            with open(%r, 'wb') as fh:\n"
                "                fh.write(data)\n" % str(got_input),
                encoding="utf-8",
            )
            fake_pkexec.chmod(0o755)
            res = subprocess.run(
                self._driver_cmd(driver, t, fake_pkexec, prompt_timeout=5.0),
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 125)
            self.assertFalse(got_input.exists())
            self.assertFalse(pw_file.exists())
            self.assertFalse((t / "UA_APPLY.waiting").exists())
            self.assertEqual((t / "UA_APPLY.noprompt").read_text(encoding="utf-8"), "NO_PROMPT\n")
            self.assertEqual((t / "UA_APPLY.prompt").read_text(encoding="utf-8"), "apply_prompt_state=wrong_action\n")
            transcript = (t / "UA_APPLY.transcript").read_text(encoding="utf-8")
            self.assertNotIn(secret, transcript)
            self.assertFalse(proof.validate_prompt_transcript(transcript, proof.UPDATEALL_POLKIT_ACTION))

    def test_pty_driver_times_out_when_no_prompt_and_kills_child(self):
        secret = "NeverSendTimeoutPw!"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret)
            got_input = t / "got_input"
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text(
                "#!/usr/bin/python3\n"
                "import select\n"
                "with open('/dev/tty', 'r+b', buffering=0) as tty:\n"
                "    tty.write(b'==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\\n')\n"
                "    tty.write(b'Authenticating as: qa\\n')\n"
                "    r, _, _ = select.select([tty.fileno()], [], [], 30.0)\n"
                "    if r:\n"
                "        data = tty.read(64)\n"
                "        if data and data != b'\\x03':\n"
                "            with open(%r, 'wb') as fh:\n"
                "                fh.write(data)\n" % str(got_input),
                encoding="utf-8",
            )
            fake_pkexec.chmod(0o755)
            res = subprocess.run(
                self._driver_cmd(driver, t, fake_pkexec, prompt_timeout=1.0),
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 124)
            self.assertFalse(got_input.exists())
            self.assertFalse(pw_file.exists())
            self.assertFalse((t / "UA_APPLY.waiting").exists())
            self.assertEqual((t / "UA_APPLY.noprompt").read_text(encoding="utf-8"), "NO_PROMPT\n")
            self.assertEqual((t / "UA_APPLY.prompt").read_text(encoding="utf-8"), "apply_prompt_state=prompt_timeout\n")
            transcript = (t / "UA_APPLY.transcript").read_text(encoding="utf-8")
            self.assertNotIn(secret, transcript)

    def test_pty_driver_redacts_echoed_password_from_transcript_and_stdout(self):
        secret = "P@ss$w0rd.*[test]!"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret)
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text(
                "#!/usr/bin/python3\n"
                "with open('/dev/tty', 'r+b', buffering=0) as tty:\n"
                "    tty.write(b'==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\\n')\n"
                "    tty.write(b'Authenticating as: qa\\nPassword: ')\n"
                "    line = tty.readline().decode('utf-8').strip()\n"
                "    tty.write(('DEBUG echoed: ' + line + '\\n==== AUTHENTICATION COMPLETE ====\\n').encode('utf-8'))\n"
                "print('{\"type\":\"result\",\"ok\":true,\"code\":\"ok\"}')\n",
                encoding="utf-8",
            )
            fake_pkexec.chmod(0o755)
            res = subprocess.run(
                self._driver_cmd(driver, t, fake_pkexec, wait_ack=False),
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            self.assertFalse(pw_file.exists())
            transcript = (t / "UA_APPLY.transcript").read_text(encoding="utf-8")
            self.assertNotIn(secret, transcript)
            self.assertNotIn(secret, res.stdout)
            self.assertNotIn(secret, res.stderr)
            self.assertIn("[REDACTED]", transcript)
            self.assertTrue(proof.validate_prompt_transcript(transcript, proof.UPDATEALL_POLKIT_ACTION))

    def test_pty_driver_rejects_bad_pw_mode_and_prompt_closed_while_waiting(self):
        secret = "ModeCheckPw99"
        # Sub-case A: 0644 password file is rejected before spawning pkexec, and deleted.
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret, pw_mode=0o644)
            ran = t / "ran"
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text("#!/usr/bin/python3\nopen(%r,'w').write('ran')\n" % str(ran), encoding="utf-8")
            fake_pkexec.chmod(0o755)
            res = subprocess.run(
                self._driver_cmd(driver, t, fake_pkexec),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(res.returncode, 2)
            self.assertFalse(ran.exists())
            self.assertFalse(pw_file.exists())
            self.assertEqual((t / "UA_APPLY.prompt").read_text(encoding="utf-8"), "apply_prompt_state=pw_file_error\n")
            self.assertNotIn(secret, (t / "UA_APPLY.transcript").read_text(encoding="utf-8"))

        # Sub-case B: child cancels/exits while driver is paused at .waiting -> password never written.
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret, pw_mode=0o600)
            got_input = t / "got_input"
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text(
                "#!/usr/bin/python3\n"
                "import time\n"
                "with open('/dev/tty', 'r+b', buffering=0) as tty:\n"
                "    tty.write(b'==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\\n')\n"
                "    tty.write(b'Password: ')\n"
                "    time.sleep(0.3)\n"
                "    tty.write(b'\\n==== AUTHENTICATION CANCELED ====\\n')\n",
                encoding="utf-8",
            )
            fake_pkexec.chmod(0o755)
            with subprocess.Popen(
                self._driver_cmd(driver, t, fake_pkexec, wait_ack=True, ack_timeout=5.0),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            ) as proc:
                # Keep stdin open without acking while fake_pkexec cancels and exits.
                rc = proc.wait(timeout=10)
                if proc.stdin is not None:
                    proc.stdin.close()
                stdout = proc.stdout.read() if proc.stdout else ""
                stderr = proc.stderr.read() if proc.stderr else ""
            self.assertEqual(rc, 125, stderr or stdout)
            self.assertFalse(got_input.exists())
            self.assertFalse(pw_file.exists())
            self.assertFalse((t / "UA_APPLY.waiting").exists())
            self.assertEqual((t / "UA_APPLY.noprompt").read_text(encoding="utf-8"), "NO_PROMPT\n")
            self.assertIn((t / "UA_APPLY.prompt").read_text(encoding="utf-8"), (
                "apply_prompt_state=prompt_lost\n",
                "apply_prompt_state=prompt_closed\n",
            ))
            self.assertNotIn(secret, (t / "UA_APPLY.transcript").read_text(encoding="utf-8"))

    def test_colored_polkit_banners_match_fail_closed(self):
        aid = proof.UPDATEALL_POLKIT_ACTION
        other = "org.freedesktop.policykit.exec"

        def paint(text: str) -> str:
            return "\x1b[1;31m%s\x1b[0m" % text

        ready = (
            paint("==== AUTHENTICATING FOR %s ====" % aid) + "\r\n"
            "Authenticating as: qa\r\n"
            "\x1b[1;31mPassword: \x1b[0m"
        )
        ready_osc = "\x1b]0;pkexec\x07" + ready
        self.assertEqual(proof.check_prompt(ready, aid), "ready")
        self.assertEqual(proof.check_prompt(ready_osc, aid), "ready")
        doubled = paint("==== AUTHENTICATING FOR %s ====" % aid) + "\r\r\nPassword: "
        self.assertEqual(proof.check_prompt(doubled, aid), "ready")
        self.assertTrue(proof.validate_prompt_transcript(ready, aid))
        self.assertIn("\x1b[1;31m", ready)

        def ended(label: str) -> str:
            return ready + "\r\n" + paint(label) + "\r"

        for label in (
            "==== AUTHENTICATION COMPLETE ====",
            "==== AUTHENTICATION FAILED ====",
            "==== AUTHENTICATION CANCELED ====",
        ):
            self.assertEqual(proof.check_prompt(ended(label), aid), "auth_ended")
            self.assertNotEqual(proof.check_prompt(ended(label), aid), "ready")

        # A finished transcript still proves the prompt action; the raw CSI stays in evidence.
        finished = ready + "\r\n" + paint("==== AUTHENTICATION COMPLETE ====")
        self.assertTrue(proof.validate_prompt_transcript(finished, aid))
        plan_and_apply = "--- UA_PLAN ---\n%s\n--- UA_APPLY ---\n%s\n" % (finished, finished)
        evidence = self.evidence(prompt_transcript=plan_and_apply)
        self.assertIn("\x1b[1;31m", evidence)
        verified = proof.evaluate_updateall_evidence(evidence, True, True, True)
        self.assertTrue(verified["pkexec prompt transcript verified"])

        wrong = paint("==== AUTHENTICATING FOR %s ====" % other) + "\nPassword: "
        self.assertEqual(proof.check_prompt(wrong, aid), "wrong_action")
        self.assertFalse(proof.validate_prompt_transcript(wrong, aid))
        wrong_ev = self.evidence(prompt_transcript="--- UA_PLAN ---\n%s\n--- UA_APPLY ---\n%s\n" % (wrong, wrong))
        self.assertFalse(
            proof.evaluate_updateall_evidence(wrong_ev, True, True, True)["pkexec prompt transcript verified"]
        )

        extra = ready + "\n" + paint("==== AUTHENTICATING FOR %s ====" % other)
        self.assertEqual(proof.check_prompt(extra, aid), "wrong_action")

        forged = "==== AUTHENTICATING FOR org.avalonos.softwarecenter\x1b[31m.update-all ====\nPassword: "
        self.assertEqual(proof.check_prompt(forged, aid), "wrong_action")
        self.assertFalse(proof.validate_prompt_transcript(forged, aid))
        shorter = "org.avalonos.softwarecenter"
        forged_shorter = "==== AUTHENTICATING FOR org.avalonos\x1b[31m.softwarecenter ====\nPassword: "
        self.assertNotEqual(proof.check_prompt(forged_shorter, shorter), "ready")
        self.assertFalse(proof.validate_prompt_transcript(forged_shorter, shorter))
        forged_ev = self.evidence(
            prompt_transcript="--- UA_PLAN ---\n%s\n--- UA_APPLY ---\n%s\n" % (forged, ready)
        )
        self.assertIn("\x1b[31m", forged_ev)
        self.assertFalse(
            proof.evaluate_updateall_evidence(forged_ev, True, True, True)["pkexec prompt transcript verified"]
        )

        glued_pw = paint("==== AUTHENTICATING FOR %s ====" % aid) + "\nPass\x1b[31mword: "
        self.assertNotEqual(proof.check_prompt(glued_pw, aid), "ready")
        self.assertFalse(proof.validate_prompt_transcript(glued_pw, aid))

    def test_bare_cr_splits_transcript_lines_and_guest_host_agree(self):
        # B20: internal bare CR is a line separator; guest and host parsers agree.
        aid = proof.UPDATEALL_POLKIT_ACTION
        good = "==== AUTHENTICATING FOR %s ====" % aid

        # Trailing CR on Password: prompt and CR CR LF still match.
        self.assertEqual(proof.check_prompt(good + "\r\nPassword: \r", aid), "ready")
        self.assertEqual(proof.check_prompt(good + "\r\r\nPassword: ", aid), "ready")
        # Bare CR overwriting Password: with spaces is not ready.
        self.assertEqual(proof.check_prompt(good + "\nPassword: \r   ", aid), "pending")

        # Bare CR cannot hide an auth-end banner or a second action banner.
        hidden_cancel = good + "\n==== AUTHENTICATION CANCELED ====\r \nPassword: "
        self.assertEqual(proof.check_prompt(hidden_cancel, aid), "auth_ended")

        glued_second_and_end = (
            good + "\n==== AUTHENTICATING FOR org.evil.action ====\r==== AUTHENTICATION FAILED ====\nPassword: "
        )
        self.assertEqual(proof.check_prompt(glued_second_and_end, aid), "wrong_action")
        self.assertFalse(proof.validate_prompt_transcript(glued_second_and_end, aid))
        parsed_1 = proof.parse_prompt_transcripts("--- UA_PLAN ---\n%s\n" % glued_second_and_end)
        self.assertFalse(proof.validate_prompt_transcript(parsed_1.get("UA_PLAN", ""), aid))

        prefixed_second = good + "\nnoise\r==== AUTHENTICATING FOR org.evil.action ====\nPassword: "
        self.assertEqual(proof.check_prompt(prefixed_second, aid), "wrong_action")
        self.assertFalse(proof.validate_prompt_transcript(prefixed_second, aid))
        parsed_2 = proof.parse_prompt_transcripts("--- UA_PLAN ---\n%s\n" % prefixed_second)
        self.assertFalse(proof.validate_prompt_transcript(parsed_2.get("UA_PLAN", ""), aid))

        # Verify embedded guest driver helpers produce the exact same classification.
        guest_ns: dict = {}
        exec(compile(proof.build_guest_pkexec_pty_driver(), "pkexec-pty-driver.py", "exec"), guest_ns)
        for sample in (
            good + "\r\nPassword: \r",
            good + "\nPassword: \r   ",
            hidden_cancel,
            glued_second_and_end,
            prefixed_second,
        ):
            self.assertEqual(guest_ns["check_prompt"](sample, aid), proof.check_prompt(sample, aid))

    def test_osc_payload_cannot_bypass_banner_or_password_contiguity(self):
        # B21: OSC payload on the same line cannot satisfy banner or Password: contiguity.
        aid = proof.UPDATEALL_POLKIT_ACTION
        banner = "==== AUTHENTICATING FOR %s ====" % aid

        osc_then_csi_banner = (
            "\x1b]0;%s\x07==== AUTHENTICATING FOR org.avalonos.softwarecenter\x1b[31m.update-all ====\nPassword: "
            % banner
        )
        self.assertEqual(proof.check_prompt(osc_then_csi_banner, aid), "wrong_action")
        self.assertFalse(proof.validate_prompt_transcript(osc_then_csi_banner, aid))

        osc_then_osc_banner = (
            "\x1b]0;%s\x07==== AUTHENTICATING FOR %s\x1b]0;.evil-suffix\x07 ====\nPassword: "
            % (banner, aid)
        )
        self.assertEqual(proof.check_prompt(osc_then_osc_banner, aid), "wrong_action")
        self.assertFalse(proof.validate_prompt_transcript(osc_then_osc_banner, aid))

        trailing_osc_banner = (
            "==== AUTHENTICATING FOR org.avalonos\x1b[31m.softwarecenter.update-all ====\x1b]0;%s\x07\nPassword: "
            % banner
        )
        self.assertEqual(proof.check_prompt(trailing_osc_banner, aid), "wrong_action")
        self.assertFalse(proof.validate_prompt_transcript(trailing_osc_banner, aid))

        osc_pw_bypass = banner + "\n\x1b]0;Password:\x07Pass\x1b[31mword: "
        self.assertNotEqual(proof.check_prompt(osc_pw_bypass, aid), "ready")
        self.assertFalse(proof.validate_prompt_transcript(osc_pw_bypass, aid))

        osc_pw_colon_split = banner + "\n\x1b]0;Password:\x07Password\x1b[0m: "
        self.assertNotEqual(proof.check_prompt(osc_pw_colon_split, aid), "ready")
        self.assertFalse(proof.validate_prompt_transcript(osc_pw_colon_split, aid))

        # Legitimate colored prompts (including space or [REDACTED] after reset) still match.
        self.assertTrue(proof.polkit_line_is_password_prompt("\x1b[1;31mPassword:\x1b[0m "))
        self.assertTrue(proof.polkit_line_is_password_prompt("\x1b[1;31mPassword: \x1b[0m"))
        self.assertFalse(proof.polkit_line_is_password_prompt("\x1b[1;31mPassword: \x1b[0m[REDACTED]"))
        self.assertTrue(
            proof.polkit_line_is_password_prompt("\x1b[1;31mPassword: \x1b[0m[REDACTED]", allow_redacted=True)
        )
        self.assertFalse(
            proof.polkit_line_is_password_prompt("Password: [RE\x1b[31mDACTED]", allow_redacted=True)
        )

        # CERT STR: adversarial 65 KiB CSI/OSC/CR inputs stay strictly linear (no backtracking).
        for adversarial in (
            "\x1b[" + "0" * 65500,
            "\x1b[0" * 20000,
            "\x1b[0m" * 16000 + "X",
            "\x1b]" + "a" * 65500,
            "\x1b]0;x\x07" * 9000 + "X",
            "\r" * 65500,
        ):
            self.assertIsNone(proof.polkit_banner_action(adversarial))
            self.assertFalse(proof.polkit_line_is_password_prompt(adversarial))
            self.assertIsInstance(proof.split_transcript_lines(adversarial), list)

        # Guest PTY driver refuses OSC-smuggled forged banner and never sends the password.
        secret = "NeverSendOscBypassPw!"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret)
            got_input = t / "got_input"
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text(
                "#!/usr/bin/python3\n"
                "import select\n"
                "with open('/dev/tty', 'r+b', buffering=0) as tty:\n"
                "    tty.write(%r)\n"
                "    r, _, _ = select.select([tty.fileno()], [], [], 5.0)\n"
                "    if r:\n"
                "        data = tty.read(64)\n"
                "        if data and data != b'\\x03':\n"
                "            with open(%r, 'wb') as fh:\n"
                "                fh.write(data)\n" % (osc_then_csi_banner.encode("utf-8"), str(got_input)),
                encoding="utf-8",
            )
            fake_pkexec.chmod(0o755)
            res = subprocess.run(
                self._driver_cmd(driver, t, fake_pkexec, prompt_timeout=5.0),
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 125, res.stderr or res.stdout)
            self.assertFalse(got_input.exists())
            self.assertFalse(pw_file.exists())
            self.assertEqual((t / "UA_APPLY.prompt").read_text(encoding="utf-8"), "apply_prompt_state=wrong_action\n")

    def test_unicode_control_and_format_characters_taint_transcripts(self):
        aid = proof.UPDATEALL_POLKIT_ACTION
        good = "==== AUTHENTICATING FOR %s ====" % aid
        guest_ns: dict = {}
        exec(compile(proof.build_guest_pkexec_pty_driver(), "pkexec-pty-driver.py", "exec"), guest_ns)
        for char in ("\u0007", "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\t"):
            for bad in (
                "==%s== AUTHENTICATING FOR org.evil.action ====" % char,
                "==== AUTH%sENTICATING FOR org.evil.action ====" % char,
                "==== AUTHENTICATION CAN%sCELED ====" % char,
                "Pass%sword: " % char,
                "unrelated%sline" % char,
            ):
                transcript = "%s\n%s\nPassword: " % (good, bad)
                with self.subTest(char=repr(char), line=repr(bad)):
                    self.assertEqual(proof.check_prompt(transcript, aid), "wrong_action")
                    self.assertEqual(guest_ns["check_prompt"](transcript, aid), "wrong_action")
                    self.assertFalse(proof.validate_prompt_transcript(transcript, aid))
        # Complete ANSI wrappers, including OSC's BEL terminator, remain allowed.
        wrapped = "\x1b]0;title\x07%s\x1b[0m\r\nPassword: " % good
        self.assertEqual(proof.check_prompt(wrapped, aid), "ready")
        self.assertEqual(guest_ns["check_prompt"](wrapped, aid), "ready")
        self.assertTrue(proof.validate_prompt_transcript(wrapped, aid))
        # An escape still arriving at the end of the stream is pending (never
        # ready); once the line completes, the stray ESC taints it.
        partial = good + "\x1b"
        self.assertEqual(proof.check_prompt(partial, aid), "pending")
        self.assertEqual(guest_ns["check_prompt"](partial, aid), "pending")
        self.assertEqual(proof.check_prompt(partial + "\n", aid), "wrong_action")
        self.assertEqual(guest_ns["check_prompt"](partial + "\n", aid), "wrong_action")
        self.assertEqual(proof.check_prompt(partial + "\nPassword: ", aid), "wrong_action")

    def test_split_ansi_wrapper_is_pending_not_wrong_action(self):
        aid = "org.avalonos.softwarecenter.update-list"
        banner = "==== AUTHENTICATING FOR " + aid + " ===="
        full = "\x1b[1;31m" + banner + "\x1b[0m\n"
        for cut in range(1, len(full)):
            got = proof.check_prompt(full[:cut], aid)
            self.assertEqual(got, "pending", (cut, repr(full[:cut])))
        osc = "\x1b]0;title\x1b\\" + banner + "\n"
        for cut in range(1, 12):
            self.assertEqual(proof.check_prompt(osc[:cut], aid), "pending", cut)
        # Completed malformed lines and second banners still fail closed.
        self.assertEqual(proof.check_prompt("\x1b[1;31m" + banner + "\x1b[0m\x07\n", aid), "wrong_action")
        self.assertEqual(proof.check_prompt(banner + "\n" + banner + "\n", aid), "wrong_action")
        self.assertEqual(proof.check_prompt(banner + "\n\x1b]0;\x01", aid), "wrong_action")
        self.assertEqual(proof.check_prompt(banner.replace(aid, "org.evil.action") + "\x1b[0", aid), "wrong_action")
        self.assertEqual(proof.check_prompt(banner + "\n\x1b[\u00e9", aid), "wrong_action")
        self.assertEqual(proof.check_prompt(banner + "\nok\x1b[", aid), "pending")

    def test_osc_allowlist_taints_controls_and_accepts_colored_password(self):
        # Medium-1 / Low-1 / Low-2: OSC payloads and banner cores are printable
        # ASCII only. CAN, SUB, C1 ST, BS, and U+200B inside an OSC wrapper taint
        # the line. U+034F and U+2028 inside banner tokens taint it. A coloured
        # Password: prompt with a space or [REDACTED] after the reset does not.
        aid = proof.UPDATEALL_POLKIT_ACTION
        good = "==== AUTHENTICATING FOR %s ====" % aid
        guest_ns: dict = {}
        exec(compile(proof.build_guest_pkexec_pty_driver(), "pkexec-pty-driver.py", "exec"), guest_ns)

        def assert_rejected(line: str, label: str) -> None:
            transcript = "%s\n%s\nPassword: " % (good, line)
            self.assertTrue(proof.transcript_line_is_tainted(line), label)
            self.assertEqual(guest_ns["transcript_line_is_tainted"](line), True, label)
            self.assertEqual(proof.check_prompt(transcript, aid), "wrong_action", label)
            self.assertEqual(guest_ns["check_prompt"](transcript, aid), "wrong_action", label)
            self.assertFalse(proof.validate_prompt_transcript(transcript, aid), label)
            ev = self.evidence(
                prompt_transcript="--- UA_PLAN ---\n%s\n--- UA_APPLY ---\n%s\n" % (transcript, transcript)
            )
            self.assertFalse(
                proof.evaluate_updateall_evidence(ev, True, True, True)["pkexec prompt transcript verified"],
                label,
            )

        for ch, name in (
            ("\x18", "CAN"),
            ("\x1a", "SUB"),
            ("\x9c", "C1-ST"),
            ("\x08", "BS"),
            ("\u200b", "ZWSP"),
        ):
            assert_rejected(
                "\x1b]0;%s==== AUTHENTICATING FOR org.evil.action ====\x07" % ch,
                "osc-banner-%s" % name,
            )
            assert_rejected(
                "\x1b]0;%s==== AUTHENTICATION CANCELED ====\x07" % ch,
                "osc-cancel-%s" % name,
            )

        # Reproduced bypasses: the abort/terminator is inside the OSC, and the
        # visible banner tokens are split so the old stripper treated the line
        # as empty. ST (ESC \) is the other OSC terminator.
        assert_rejected(
            "\x1b]0;\x18==\u200b== AUTH\u200bENTICATING FOR org.evil.action ==\u200b==\x07",
            "osc-can-zwsp-bel",
        )
        assert_rejected(
            "\x1b]0;\x1a=x\x08=== AUTHX\x08ENTICATING FOR org.evil.action =x\x08===\x1b\\",
            "osc-sub-bs-st",
        )
        assert_rejected(
            "\x1b]0;x\x9c==\u200b== AUTHENTICATION CANCELED ==\u200b==\x07",
            "osc-c1-cancel",
        )
        assert_rejected(
            "\x1b]0;\x08Password:\x07Password: ",
            "osc-bs-on-password",
        )
        assert_rejected(
            "\x1b]0;\x18" + good,
            "osc-can-prefixed-on-banner",
        )

        for ch, name in (("\u034f", "CGJ"), ("\u2028", "LS")):
            assert_rejected(
                "==%s== AUTH%sENTICATING FOR org.evil.action ==%s==" % (ch, ch, ch),
                "banner-token-%s" % name,
            )

        # Coloured Password: forms the prompt classifier accepts stay untainted.
        space_after = "\x1b[1;31mPassword:\x1b[0m "
        redacted = "\x1b[1;31mPassword: \x1b[0m[REDACTED]"
        for line in (space_after, redacted, "\x1b[1;31mPassword: \x1b[0m"):
            self.assertFalse(proof.transcript_line_is_tainted(line), repr(line))
            self.assertFalse(guest_ns["transcript_line_is_tainted"](line), repr(line))
        self.assertTrue(proof.polkit_line_is_password_prompt(space_after))
        self.assertTrue(guest_ns["polkit_line_is_password_prompt"](space_after))
        self.assertTrue(proof.polkit_line_is_password_prompt(redacted, allow_redacted=True))
        self.assertTrue(guest_ns["polkit_line_is_password_prompt"](redacted, allow_redacted=True))
        self.assertFalse(proof.polkit_line_is_password_prompt(redacted))

        ready = good + "\nAuthenticating as: qa\n" + space_after
        self.assertEqual(proof.check_prompt(ready, aid), "ready")
        self.assertEqual(guest_ns["check_prompt"](ready, aid), "ready")
        self.assertTrue(proof.validate_prompt_transcript(ready, aid))
        redacted_tr = good + "\n" + redacted + "\n==== AUTHENTICATION COMPLETE ===="
        self.assertEqual(proof.check_prompt(good + "\n" + redacted, aid), "pending")
        self.assertEqual(guest_ns["check_prompt"](good + "\n" + redacted, aid), "pending")
        self.assertTrue(proof.validate_prompt_transcript(redacted_tr, aid))
        ev_ok = self.evidence(
            prompt_transcript="--- UA_PLAN ---\n%s\n--- UA_APPLY ---\n%s\n" % (redacted_tr, ready)
        )
        self.assertTrue(
            proof.evaluate_updateall_evidence(ev_ok, True, True, True)["pkexec prompt transcript verified"]
        )

        # Forms the prompt classifier does not accept stay tainted.
        for bad in (
            "\x1b[1;31mPassword:\x1b[0m\t",
            "\x1b[1;31mPassword:\x1b[0m extra",
            "\x1b]0;\x18Password:\x07 ",
            "Pass\x1b[31mword: ",
        ):
            self.assertTrue(proof.transcript_line_is_tainted(bad), repr(bad))
            self.assertTrue(guest_ns["transcript_line_is_tainted"](bad), repr(bad))
            self.assertEqual(proof.check_prompt(good + "\n" + bad, aid), "wrong_action", repr(bad))
            self.assertEqual(guest_ns["check_prompt"](good + "\n" + bad, aid), "wrong_action", repr(bad))

    def test_malformed_second_banner_taints_prompt(self):
        # B23: any malformed AUTHENTICATING FOR banner (stray ESC anywhere, empty or invalid
        # action id, disrupted prefix/suffix, OSC smuggling, or oversized line) taints the
        # prompt in both the embedded guest PTY driver and the host evidence evaluator.
        aid = proof.UPDATEALL_POLKIT_ACTION
        good = "==== AUTHENTICATING FOR %s ====" % aid
        guest_ns: dict = {}
        exec(compile(proof.build_guest_pkexec_pty_driver(), "pkexec-pty-driver.py", "exec"), guest_ns)

        malformed_banners = [
            # Review-reproduced positions: after closing delimiter, between FOR and space,
            # and immediately before closing delimiter.
            "==== AUTHENTICATING FOR org.evil.action ====\x1b",
            "==== AUTHENTICATING FOR org.evil.action ====\x1b[31",
            "==== AUTHENTICATING FOR org.evil.action ====\x1b]0;title",
            "==== AUTHENTICATING FOR\x1b org.evil.action ====",
            "==== AUTHENTICATING FOR\x1b[31 org.evil.action ====",
            "==== AUTHENTICATING FOR org.evil.action \x1b====",
            "==== AUTHENTICATING FOR org.evil.action\x1b ====",
            # Stray ESC in other positions (before/inside prefix, words, action id, suffix).
            "\x1b==== AUTHENTICATING FOR org.evil.action ====",
            "==\x1b== AUTHENTICATING FOR org.evil.action ====",
            "====\x1b AUTHENTICATING FOR org.evil.action ====",
            "==== AUTH\x1bENTICATING FOR org.evil.action ====",
            "==== AUTH\x1b[31ENTICATING FOR org.evil.action ====",
            "==== AUTHENTICATING\x1b FOR org.evil.action ====",
            "==== AUTHENTICATING F\x1bOR org.evil.action ====",
            "==== AUTHENTICATING FOR org.evil\x1b.action ====",
            "==== AUTHENTICATING FOR org.evil.action ==\x1b==",
            "==== AUTHENTICATING FOR org.evil.action ====\x1b[0m\x1b",
            good + "\x1b",
            # Empty or invalid action ids.
            "==== AUTHENTICATING FOR \x1b[31m ====",
            "==== AUTHENTICATING FOR ====",
            "==== AUTHENTICATING FOR  ====",
            "==== AUTHENTICATING FOR    ====",
            "==== AUTHENTICATING FOR \x1b[31 ====",
            "==== AUTHENTICATING FOR org.evil action ====",
            "==== AUTHENTICATING FOR .. ====",
            "==== AUTHENTICATING FOR org..evil ====",
            "==== AUTHENTICATING FOR org.evil\x07.action ====",
            "==== AUTHENTICATING FOR org.evil/action ====",
            # Disrupted prefix/suffix without ESC.
            "==== AUTHENTICATING FOR org.evil.action",
            "==== AUTHENTICATING FOR org.evil.action ===",
            "==== AUTHENTICATING FOR org.evil.action====",
            "==== AUTHENTICATING FOR org.evil.action ==== ",
            "==== AUTHENTICATING FOR org.evil.action ==== extra",
            "=== AUTHENTICATING FOR org.evil.action ====",
            "====AUTHENTICATING FOR org.evil.action ====",
            "  ==== AUTHENTICATING FOR org.evil.action ====",
            "noise ==== AUTHENTICATING FOR org.evil.action ====",
            "AUTHENTICATING FOR org.evil.action",
            "==== AUTHENTICATING FOR",
            "==== AUTHENTICATING",
            # OSC-smuggled banner on its own line or on an auth-end line.
            "\x1b]0;==== AUTHENTICATING FOR org.evil.action ====\x07",
            "\x1b]0;==== AUTHENTICATING FOR org.evil.action ====\x07==== AUTHENTICATION COMPLETE ====",
        ]
        for bad in malformed_banners:
            transcript = "%s\n%s\nPassword: " % (good, bad)
            self.assertEqual(proof.check_prompt(transcript, aid), "wrong_action", repr(bad))
            self.assertEqual(guest_ns["check_prompt"](transcript, aid), "wrong_action", repr(bad))
            self.assertFalse(proof.validate_prompt_transcript(transcript, aid), repr(bad))
            # Malformed second banner even at EOF without trailing newline/Password: taints immediately.
            tail_second = "%s\n%s" % (good, bad)
            self.assertEqual(proof.check_prompt(tail_second, aid), "wrong_action", repr(bad))
            self.assertEqual(guest_ns["check_prompt"](tail_second, aid), "wrong_action", repr(bad))
            self.assertFalse(proof.validate_prompt_transcript(tail_second, aid), repr(bad))

        # Full host evidence evaluator path rejects transcripts with malformed second banners.
        clean_transcript = "%s\nAuthenticating as: qa\nPassword: \n==== AUTHENTICATION COMPLETE ====" % good
        for bad in (
            "==== AUTHENTICATING FOR org.evil.action ====\x1b",
            "==== AUTHENTICATING FOR\x1b org.evil.action ====",
            "==== AUTHENTICATING FOR org.evil.action \x1b====",
            "==== AUTHENTICATING FOR org.evil.action",
            "==== AUTHENTICATING FOR org.evil action ====",
        ):
            bad_transcript = "%s\n%s\nPassword: \n==== AUTHENTICATION COMPLETE ====" % (good, bad)
            ev = self.evidence(
                prompt_transcript="--- UA_PLAN ---\n%s\n--- UA_APPLY ---\n%s\n"
                % (bad_transcript, clean_transcript)
            )
            self.assertFalse(
                proof.evaluate_updateall_evidence(ev, True, True, True)["pkexec prompt transcript verified"],
                repr(bad),
            )

        # OSC smuggling inside a valid banner's outer wrapper also taints.
        smuggled_outer = "\x1b]0;==== AUTHENTICATING FOR org.evil.action ====\x07%s\nPassword: " % good
        self.assertEqual(proof.check_prompt(smuggled_outer, aid), "wrong_action")
        self.assertEqual(guest_ns["check_prompt"](smuggled_outer, aid), "wrong_action")
        self.assertFalse(proof.validate_prompt_transcript(smuggled_outer, aid))

        # Oversized line (> 65536 chars) cannot hide a second banner in guest or host checks.
        oversized = "%s\n%s\nPassword: " % (good, "x" * 65540)
        self.assertEqual(proof.check_prompt(oversized, aid), "wrong_action")
        self.assertEqual(guest_ns["check_prompt"](oversized, aid), "wrong_action")
        self.assertFalse(proof.validate_prompt_transcript(oversized, aid))

        # Partial first banner still streaming over PTY stays pending (never ready, never premature kill).
        for partial in (
            "\x1b[1;31m==== AUTHENTICATING FOR org.avalonos.",
        ):
            self.assertEqual(proof.check_prompt(partial, aid), "pending", repr(partial))
            self.assertEqual(guest_ns["check_prompt"](partial, aid), "pending", repr(partial))
            self.assertFalse(proof.validate_prompt_transcript(partial, aid), repr(partial))

    def test_pty_driver_accepts_colored_banner_and_keeps_raw_transcript(self):
        secret = "ColorBannerPw#1"
        aid = proof.UPDATEALL_POLKIT_ACTION
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret)
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text(
                "#!/usr/bin/python3\n"
                "with open('/dev/tty', 'r+b', buffering=0) as tty:\n"
                "    tty.write(b'\\x1b[1;31m==== AUTHENTICATING FOR %s ====\\x1b[0m\\n')\n"
                "    tty.write(b'Authenticating as: qa\\n')\n"
                "    tty.write(b'\\x1b]0;pkexec\\x07Password: ')\n"
                "    line = tty.readline().decode('utf-8').strip()\n"
                "    tty.write(b'\\n\\x1b[1;31m==== AUTHENTICATION COMPLETE ====\\x1b[0m\\n')\n"
                "print('ok' if line == %r else 'bad')\n" % (aid, secret),
                encoding="utf-8",
            )
            fake_pkexec.chmod(0o755)
            res = subprocess.run(
                self._driver_cmd(driver, t, fake_pkexec, wait_ack=False),
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            self.assertFalse(pw_file.exists())
            self.assertEqual((t / "UA_APPLY.out").read_text(encoding="utf-8").strip(), "ok")
            transcript = (t / "UA_APPLY.transcript").read_text(encoding="utf-8")
            self.assertIn("\x1b[1;31m", transcript)
            self.assertIn("\x1b]0;pkexec\x07", transcript)
            self.assertNotIn(secret, transcript)
            self.assertNotIn(secret, res.stdout)
            self.assertTrue(proof.validate_prompt_transcript(transcript, aid))

    def test_pty_driver_rejects_csi_injected_inside_action_id(self):
        secret = "NeverSendForgedIdPw!"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret)
            got_input = t / "got_input"
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text(
                "#!/usr/bin/python3\n"
                "import select\n"
                "with open('/dev/tty', 'r+b', buffering=0) as tty:\n"
                "    tty.write(b'==== AUTHENTICATING FOR org.avalonos.softwarecenter\\x1b[31m.update-all ====\\n')\n"
                "    tty.write(b'Password: ')\n"
                "    r, _, _ = select.select([tty.fileno()], [], [], 5.0)\n"
                "    if r:\n"
                "        data = tty.read(64)\n"
                "        if data and data != b'\\x03':\n"
                "            with open(%r, 'wb') as fh:\n"
                "                fh.write(data)\n" % str(got_input),
                encoding="utf-8",
            )
            fake_pkexec.chmod(0o755)
            res = subprocess.run(
                self._driver_cmd(driver, t, fake_pkexec, prompt_timeout=5.0),
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 125, res.stderr or res.stdout)
            self.assertFalse(got_input.exists())
            self.assertFalse(pw_file.exists())
            self.assertEqual((t / "UA_APPLY.prompt").read_text(encoding="utf-8"), "apply_prompt_state=wrong_action\n")
            transcript = (t / "UA_APPLY.transcript").read_text(encoding="utf-8")
            self.assertIn("\x1b[31m", transcript)
            self.assertNotIn(secret, transcript)
            self.assertFalse(proof.validate_prompt_transcript(transcript, proof.UPDATEALL_POLKIT_ACTION))

    def test_password_unlink_failure_does_not_submit(self):
        secret = "UnlinkFailPw#9"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver, pw_file, _ = self._write_driver_and_req(t, secret)
            ran = t / "ran"
            fake_pkexec = t / "fake_pkexec.py"
            fake_pkexec.write_text("#!/usr/bin/python3\nopen(%r, 'w').write('ran')\n" % str(ran), encoding="utf-8")
            fake_pkexec.chmod(0o755)
            ns = {"__name__": "pkexec_pty_driver"}
            exec(compile(driver.read_text(encoding="ascii"), "pkexec-pty-driver.py", "exec"), ns)
            real_unlink = os.unlink

            def failing_pw_unlink(path):
                if str(path).endswith(".pw"):
                    raise OSError("password unlink failed")
                return real_unlink(path)

            argv = [
                "--action-id", proof.UPDATEALL_POLKIT_ACTION,
                "--pw-file", str(pw_file),
                "--req-file", str(t / "UA_PLAN_REQ.json"),
                "--out-file", str(t / "UA_APPLY.out"),
                "--err-file", str(t / "UA_APPLY.err"),
                "--waiting-file", str(t / "UA_APPLY.waiting"),
                "--noprompt-file", str(t / "UA_APPLY.noprompt"),
                "--prompt-file", str(t / "UA_APPLY.prompt"),
                "--prompt-key", "apply_prompt_state",
                "--transcript-file", str(t / "UA_APPLY.transcript"),
                "--prompt-timeout", "2",
                "--ack-timeout", "2",
                "--exec-timeout", "2",
                "--", str(fake_pkexec), "/usr/libexec/avalonos/sc-update-all", "update-all",
            ]
            os.unlink = failing_pw_unlink
            try:
                rc = ns["main"](argv)
            finally:
                os.unlink = real_unlink
            self.assertEqual(rc, 2)
            self.assertFalse(ran.exists())
            self.assertTrue(pw_file.exists())
            self.assertEqual((t / "UA_APPLY.prompt").read_text(encoding="utf-8"), "apply_prompt_state=pw_file_error\n")
            transcript = (t / "UA_APPLY.transcript").read_text(encoding="utf-8")
            self.assertNotIn(secret, transcript)
            self.assertIn("pw_file_error", transcript)

    def test_done_marker_written_after_driver_rc_recorded(self):
        for marker, rc_name, builder in (
            ("UA_PLAN", "plan_rc", lambda: proof.build_guest_updateall_plan_script("UA_PLAN")),
            ("UA_REPLAN", "plan_rc", lambda: proof.build_guest_updateall_plan_script("UA_REPLAN")),
            ("UA_APPLY", "update_rc", lambda: proof.build_guest_updateall_apply_script("UA_APPLY")),
        ):
            wrapped = proof.wrap_guest_script(builder(), marker)
            finish, body = wrapped.split("trap finish EXIT", 1)
            sync_at = finish.find("sync || rc=1")
            done_at = finish.find("%s.done" % marker)
            self.assertGreaterEqual(sync_at, 0)
            self.assertLess(sync_at, done_at)
            rc_write = "printf '%s=" % rc_name
            self.assertLess(body.find(rc_write), body.find("sync || exit 1"))
            with tempfile.TemporaryDirectory() as tmp:
                Path(tmp, "pkexec-pty-driver.py").write_text("import sys\nsys.exit(4)\n", encoding="utf-8")
                if marker == "UA_APPLY":
                    Path(tmp, "UA_PLAN_REQ.json").write_text("{}", encoding="utf-8")
                script = wrapped.replace("P=/mnt/aosproof", "P=" + tmp)
                script = script.replace("sync || rc=1", ":").replace("sync || exit 1", ":")
                script = script.replace(
                    "printf '%s=%%s\\n' \"$%s\" > \"$P/%s.rc\" || exit 1" % (rc_name, rc_name, "UA_PLAN" if rc_name == "plan_rc" else "UA_APPLY"),
                    "printf '%s=%%s\\n' \"$%s\" > \"$P/%s.rc\" || exit 1\nprintf 'rc-recorded\\n' >> \"$P/order.log\""
                    % (rc_name, rc_name, "UA_PLAN" if rc_name == "plan_rc" else "UA_APPLY"),
                )
                script = script.replace(
                    "printf 'rc=%%s\\n' \"$rc\" > \"$P/%s.done\" || rc=1" % marker,
                    "printf 'done-written\\n' >> \"$P/order.log\"\nprintf 'rc=%%s\\n' \"$rc\" > \"$P/%s.done\" || rc=1" % marker,
                )
                res = subprocess.run(["/bin/bash"], input=script, text=True, capture_output=True, timeout=15)
                self.assertEqual(res.returncode, 0, res.stderr)
                rc_file = "UA_PLAN.rc" if rc_name == "plan_rc" else "UA_APPLY.rc"
                self.assertEqual(Path(tmp, rc_file).read_text(encoding="utf-8"), "%s=4\n" % rc_name)
                self.assertEqual(Path(tmp, "%s.done" % marker).read_text(encoding="utf-8"), "rc=0\n")
                self.assertEqual(
                    Path(tmp, "order.log").read_text(encoding="utf-8"),
                    "rc-recorded\ndone-written\n",
                )

    def test_proof_secret_file_write_and_remove_helpers(self):
        with tempfile.TemporaryDirectory() as tmp:
            proof_img = os.path.join(tmp, "proof.img")
            Path(proof_img).write_bytes(b"img")
            recorded_cmds: list[list[str]] = []
            observed_modes: list[int] = []

            def fake_run_cmd(argv, **kwargs):
                recorded_cmds.append(list(argv))
                cmd_str = argv[3]
                if cmd_str.startswith("write "):
                    src_path = cmd_str.split()[1]
                    observed_modes.append(os.stat(src_path).st_mode & 0o777)
                    return subprocess.CompletedProcess(argv, 0, "Allocated inode: 42\n", "debugfs 1.47\n")
                return subprocess.CompletedProcess(argv, 0, "", "debugfs 1.47\n")

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd):
                proof.write_proof_secret_files(proof_img, "TestPw123!")

            self.assertEqual(observed_modes, [0o600, 0o600, 0o600])
            for name in proof.UPDATEALL_PW_FILES:
                self.assertTrue(any(c[3] == "set_inode_field /%s mode 0100600" % name for c in recorded_cmds))
                self.assertTrue(any(c[3] == "set_inode_field /%s uid 1000" % name for c in recorded_cmds))
                self.assertTrue(any(c[3] == "set_inode_field /%s gid 1000" % name for c in recorded_cmds))

            # Removal: UA_PLAN.pw already gone, UA_REPLAN.pw removed cleanly, UA_APPLY.pw fails rm.
            state = {"UA_REPLAN.pw": True, "UA_APPLY.pw": True}
            def fake_rm_cmd(argv, **kwargs):
                cmd_str = argv[-2]
                if cmd_str.startswith("stat /"):
                    name = cmd_str[len("stat /"):]
                    if state.get(name):
                        return subprocess.CompletedProcess(argv, 0, "Type: regular Size: 10\n", "debugfs 1.47\n")
                    return subprocess.CompletedProcess(argv, 0, "", "File not found by ext2_lookup\n")
                if cmd_str.startswith("rm /"):
                    name = cmd_str[len("rm /"):]
                    if name == "UA_APPLY.pw":
                        raise RuntimeError("rm blocked")
                    state[name] = False
                    return subprocess.CompletedProcess(argv, 0, "", "debugfs 1.47\n")
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(proof, "run_cmd", side_effect=fake_rm_cmd):
                failures = proof.remove_proof_secret_files(proof_img)
            self.assertEqual(failures, ["proof:UA_APPLY.pw (RuntimeError)"])
            self.assertFalse(state["UA_REPLAN.pw"])

    def test_remediation_script_refuses_initial_stock_rc_ge_2(self):
        wrapped = proof.wrap_guest_script(proof.build_guest_updateall_remediate_script(), "UA_REMED")
        for rc_content in ("scan_rc=2\n", "scan_rc=3\n", None):
            with tempfile.TemporaryDirectory() as tmp:
                if rc_content is not None:
                    Path(tmp, "UA_STOCK_SCAN.rc").write_text(rc_content, encoding="utf-8")
                script = wrapped.replace("P=/mnt/aosproof", "P=" + tmp).replace("sync || rc=1", ":")
                res = subprocess.run(["/bin/bash"], input=script, text=True, capture_output=True)
                self.assertEqual(res.returncode, 1)
                self.assertEqual(Path(tmp, "UA_REMED.done").read_text(encoding="utf-8"), "rc=1\n")
                remed_txt = Path(tmp, "UA_REMEDIATION.txt").read_text(encoding="utf-8")
                self.assertIn("REFUSED:", remed_txt)

    def test_remediation_overall_deadline_bounds_execution(self):
        self.assertLessEqual(proof.UPDATEALL_REMED_OVERALL_TIMEOUT, 420)
        self.assertGreaterEqual(proof.UPDATEALL_REMED_HOST_TIMEOUT, 900)
        self.assertLess(proof.UPDATEALL_REMED_OVERALL_TIMEOUT, proof.UPDATEALL_REMED_HOST_TIMEOUT)
        script = proof.build_guest_updateall_remediate_script()
        blocks = re.findall(r"<<'PYEOF'\n(.*?)\nPYEOF\n", script, flags=re.S)
        self.assertEqual(len(blocks), 1)
        py_src = blocks[0]
        self.assertIn("overall_budget = %d.0" % proof.UPDATEALL_REMED_OVERALL_TIMEOUT, py_src)
        self.assertIn("TimeoutExpired", py_src)
        # Execute the embedded remediation code with an immediately expired budget (0.0 s).
        expired_src = py_src.replace(
            "overall_budget = %d.0" % proof.UPDATEALL_REMED_OVERALL_TIMEOUT,
            "overall_budget = 0.0",
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp, "UA_REMEDIATION.txt")
            res = subprocess.run(["/usr/bin/python3", "-", str(out_file)], input=expired_src, text=True, capture_output=True)
            self.assertEqual(res.returncode, 1)
            self.assertIn("exceeded", out_file.read_text(encoding="utf-8"))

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
            ev = self.evidence(
                stock=0, scan=1, fixture=fixture,
                replan_prompt_state="prompt_seen",
            )
            ev += "=== SECTION: remediation ===\nTEST-ONLY empty-plan remediation: downgraded tzdata\n"

            plan_empty = '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[],"flatpak":[]}}'
            plan_full = '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[{"name":"tzdata"}],"flatpak":[]}}'
            plan_reads = {"count": 0}
            commands_typed: list[str] = []
            keys_sent: list[list[str]] = []

            class StubVM:
                def __init__(self, name, fw_pair, disk_path, out_dir, tag, extra, proof_path, kit, mem_mb, seed_image=None):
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

                def keys(self, key_list):
                    keys_sent.append(list(key_list))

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
                if name.endswith(".waiting"):
                    return "WAITING\n"
                if name.endswith(".done"):
                    return None
                if name == "UA_STOCK_SCAN.rc":
                    return "scan_rc=0\n"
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

            wait_calls: list[tuple[str, int]] = []
            def fake_wait_done(_vm, _proof, marker, timeout):
                wait_calls.append((marker, timeout))
                return True, ""

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd) as run_cmd_mock, \
                 mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "write_proof_secret_files") as write_pw_mock, \
                 mock.patch.object(proof, "remove_proof_secret_files", return_value=[]) as rm_pw_mock, \
                 mock.patch.object(proof, "VM", StubVM), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "sudo_auth_vt"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "run_guest", return_value=(True, "")), \
                 mock.patch.object(proof, "wait_done", side_effect=fake_wait_done), \
                 mock.patch.object(proof, "read_proof", side_effect=fake_read_proof), \
                 mock.patch.object(proof.time, "sleep"):
                res = proof.step_update_all(
                    "autoupdate-uefi", ("/c", "/v"), disk, tmp, tmp, "qa", "pw", proof_img, 4096, 10,
                )

            self.assertEqual(res["status"], "PASS", res)
            self.assertTrue(all(res["checks"].values()))
            # Host supplied password via proof disk helper and NEVER typed password via line_secret.
            write_pw_mock.assert_called_once_with(proof_img, "pw")
            rm_pw_mock.assert_called_once_with(proof_img)
            self.assertNotIn("<SECRET>", commands_typed)
            self.assertEqual(keys_sent, [["ret"], ["ret"], ["ret"]])
            # Verify qemu-img convert used argv list + timeout and throwaway files were deleted.
            run_cmd_mock.assert_called_once_with(
                [proof.QEMU_IMG, "convert", "-O", "qcow2", disk, os.path.join(tmp, "update-all-fresh.qcow2")],
                check=True,
                timeout=proof.UPDATEALL_CONVERT_TIMEOUT,
            )
            self.assertFalse(os.path.exists(os.path.join(tmp, "update-all-fresh.qcow2")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "update-all-VARS.fd")))
            self.assertTrue(os.path.exists(disk))
            # Verify empty-plan remediation ran with host deadline >= 900 s and re-plan ran.
            self.assertTrue(any("updateall-remediate.sh" in c for c in commands_typed))
            self.assertTrue(any("updateall-replan.sh" in c for c in commands_typed))
            self.assertTrue(any("updateall-apply.sh" in c for c in commands_typed))
            remed_waits = [t for m, t in wait_calls if m == "UA_REMED.done"]
            self.assertEqual(remed_waits, [proof.UPDATEALL_REMED_HOST_TIMEOUT])
            self.assertGreaterEqual(remed_waits[0], 900)
            # Verify evidence header flags forced WARN fixture and remediation.
            ev_text = Path(tmp, "evidence-update-all.txt").read_text(encoding="utf-8")
            self.assertTrue(ev_text.startswith(fixture + "\n"))
            self.assertIn("CHECK scan warning rc 1: PASS", ev_text)
            self.assertIn("CHECK pkexec prompt transcript verified: PASS", ev_text)
            self.assertIn("CHECK throwaway disk/VARS cleaned up: PASS", ev_text)

    def test_step_update_all_fails_closed_before_remediation_on_stock_rc_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "autoupdate-uefi.qcow2")
            Path(disk).write_bytes(b"qcow2-stub")
            commands_typed: list[str] = []
            ev = self.evidence(stock=2, post_remed=-1, scan=-1, history=False)

            class StubVM:
                def __init__(self, *args, **kwargs):
                    self.powered_down = False
                def start(self): pass
                def alive(self): return not self.powered_down
                def line(self, text, *, secret=False): commands_typed.append(text)
                def keys(self, key_list): pass
                def line_secret(self, s): commands_typed.append("<SECRET>")
                def shot(self, path):
                    Path(path).write_bytes(b"\x89PNG" + b"0" * 1200)
                    return True
                def powerdown(self, timeout=90):
                    self.powered_down = True
                    return 0
                def stop(self): pass

            def fake_run_cmd(argv, **kwargs):
                Path(argv[5]).write_bytes(b"throwaway-copy")
                return subprocess.CompletedProcess(argv, 0, "", "")

            def fake_read_proof(_path, name):
                if name == "UA_STOCK_SCAN.rc":
                    return "scan_rc=2\n"
                if name == "UPDATE_ALL.txt":
                    return ev
                return None

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd), \
                 mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "write_proof_secret_files"), \
                 mock.patch.object(proof, "remove_proof_secret_files", return_value=[]), \
                 mock.patch.object(proof, "VM", StubVM), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "sudo_auth_vt"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "run_guest", return_value=(True, "")), \
                 mock.patch.object(proof, "wait_done", return_value=(True, "")), \
                 mock.patch.object(proof, "read_proof", side_effect=fake_read_proof), \
                 mock.patch.object(proof.time, "sleep"):
                res = proof.step_update_all(
                    "autoupdate-uefi", ("/c", "/v"), disk, tmp, tmp, "qa", "pw",
                    os.path.join(tmp, "proof.img"), 4096, 10,
                )

            self.assertEqual(res["status"], "FAIL")
            self.assertIn("scan_rc=2", res.get("error", ""))
            self.assertFalse(res["checks"]["initial stock scan pass or warn"])
            for forbidden in ("updateall-plan.sh", "updateall-remediate.sh", "updateall-replan.sh",
                              "updateall-prep-apply.sh", "updateall-apply.sh", "<SECRET>"):
                self.assertFalse(any(forbidden in c for c in commands_typed), "ran %s after stock rc 2" % forbidden)
            self.assertTrue(any("updateall-collect.sh" in c for c in commands_typed))
            self.assertFalse(os.path.exists(os.path.join(tmp, "update-all-fresh.qcow2")))

    def test_step_update_all_cleanup_failure_fails_step_and_reports_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "autoupdate-uefi.qcow2")
            src_vars = os.path.join(tmp, "autoupdate-uefi-VARS.fd")
            Path(disk).write_bytes(b"qcow2-stub")
            Path(src_vars).write_bytes(b"vars-stub")
            ev = self.evidence(stock=1, post_remed=1, scan=1, fixture="none")

            class StubVM:
                def __init__(self, *args, **kwargs):
                    self.powered_down = False
                def start(self): pass
                def alive(self): return not self.powered_down
                def line(self, text, *, secret=False): pass
                def keys(self, key_list): pass
                def line_secret(self, s): pass
                def shot(self, path):
                    Path(path).write_bytes(b"\x89PNG" + b"0" * 1200)
                    return True
                def powerdown(self, timeout=90):
                    self.powered_down = True
                    return 0
                def stop(self): pass

            def fake_run_cmd(argv, **kwargs):
                Path(argv[5]).write_bytes(b"throwaway-copy")
                return subprocess.CompletedProcess(argv, 0, "", "")

            plan_full = '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[{"name":"tzdata"}],"flatpak":[]}}'
            def fake_read_proof(_path, name):
                if name.endswith(".started"):
                    return "STARTED\n"
                if name.endswith(".waiting"):
                    return "WAITING\n"
                if name == "UA_STOCK_SCAN.rc":
                    return "scan_rc=1\n"
                if name == "UA_PLAN.rc":
                    return "plan_rc=0\n"
                if name == "UA_PLAN.out":
                    return plan_full
                if name == "UA_PLAN_EXTRACT.rc":
                    return "extract_rc=0\n"
                if name == "UPDATE_ALL.txt":
                    return ev
                return None

            real_unlink = os.unlink
            def failing_unlink(path):
                if os.path.basename(path) == "update-all-fresh.qcow2":
                    raise PermissionError("busy")
                return real_unlink(path)

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd), \
                 mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "write_proof_secret_files"), \
                 mock.patch.object(proof, "remove_proof_secret_files", return_value=[]), \
                 mock.patch.object(proof, "VM", StubVM), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "sudo_auth_vt"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "run_guest", return_value=(True, "")), \
                 mock.patch.object(proof, "wait_done", return_value=(True, "")), \
                 mock.patch.object(proof, "read_proof", side_effect=fake_read_proof), \
                 mock.patch.object(proof.os, "unlink", side_effect=failing_unlink), \
                 mock.patch.object(proof.time, "sleep"):
                res = proof.step_update_all(
                    "autoupdate-uefi", ("/c", "/v"), disk, tmp, tmp, "qa", "pw",
                    os.path.join(tmp, "proof.img"), 4096, 10,
                )

            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["checks"]["throwaway disk/VARS cleaned up"])
            self.assertIn("update-all-fresh.qcow2", res.get("error", ""))
            ev_text = Path(tmp, "evidence-update-all.txt").read_text(encoding="utf-8")
            self.assertIn("CHECK throwaway disk/VARS cleaned up: FAIL", ev_text)
            self.assertIn("update-all-fresh.qcow2", ev_text)

    def test_step_update_all_convert_timeout_cleans_up_and_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "autoupdate-uefi.qcow2")
            copy_disk = os.path.join(tmp, "update-all-fresh.qcow2")
            Path(disk).write_bytes(b"qcow2-stub")

            def timeout_run_cmd(argv, **kwargs):
                self.assertEqual(kwargs.get("timeout"), proof.UPDATEALL_CONVERT_TIMEOUT)
                Path(argv[5]).write_bytes(b"partial-copy")
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

            with mock.patch.object(proof, "run_cmd", side_effect=timeout_run_cmd):
                res = proof.step_update_all(
                    "autoupdate-uefi", ("/c", "/v"), disk, tmp, tmp, "qa", "pw",
                    os.path.join(tmp, "proof.img"), 4096, 10,
                )

            self.assertEqual(res["status"], "FAIL")
            self.assertIn("timed out", res.get("error", ""))
            self.assertTrue(res["checks"]["throwaway disk/VARS cleaned up"])
            self.assertFalse(os.path.exists(copy_disk))
            ev_text = Path(tmp, "evidence-update-all.txt").read_text(encoding="utf-8")
            self.assertIn("qemu-img convert timed out", ev_text)

    def test_step_update_all_no_polkit_prompt_types_nothing_and_records_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "autoupdate-uefi.qcow2")
            Path(disk).write_bytes(b"qcow2-stub")
            secrets_typed: list[str] = []
            ev = self.evidence(
                stock=1, post_remed=1, scan=1, fixture="none",
                apply_prompt_state="no_prompt",
                prompt_transcript=self.sample_transcript(include_apply=False),
            )

            class StubVM:
                def __init__(self, *args, **kwargs):
                    self.powered_down = False
                def start(self): pass
                def alive(self): return not self.powered_down
                def line(self, text, *, secret=False): pass
                def keys(self, key_list): pass
                def line_secret(self, s): secrets_typed.append(s)
                def shot(self, path):
                    Path(path).write_bytes(b"\x89PNG" + b"0" * 1200)
                    return True
                def powerdown(self, timeout=90):
                    self.powered_down = True
                    return 0
                def stop(self): pass

            def fake_run_cmd(argv, **kwargs):
                Path(argv[5]).write_bytes(b"throwaway-copy")
                return subprocess.CompletedProcess(argv, 0, "", "")

            plan_full = '{"type":"result","ok":true,"code":"ok","detail":{"rpm":[{"name":"tzdata"}],"flatpak":[]}}'
            def fake_read_proof(_path, name):
                if name.endswith(".started"):
                    return "STARTED\n"
                if name.endswith(".noprompt"):
                    return "NO_PROMPT\n"
                if name == "UA_STOCK_SCAN.rc":
                    return "scan_rc=1\n"
                if name == "UA_PLAN.rc":
                    return "plan_rc=0\n"
                if name == "UA_PLAN.out":
                    return plan_full
                if name == "UA_PLAN_EXTRACT.rc":
                    return "extract_rc=0\n"
                if name == "UPDATE_ALL.txt":
                    return ev
                return None

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd), \
                 mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "write_proof_secret_files"), \
                 mock.patch.object(proof, "remove_proof_secret_files", return_value=[]), \
                 mock.patch.object(proof, "VM", StubVM), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "sudo_auth_vt"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "run_guest", return_value=(True, "")), \
                 mock.patch.object(proof, "wait_done", return_value=(True, "")), \
                 mock.patch.object(proof, "read_proof", side_effect=fake_read_proof), \
                 mock.patch.object(proof.time, "sleep"):
                res = proof.step_update_all(
                    "autoupdate-uefi", ("/c", "/v"), disk, tmp, tmp, "qa", "SuperSecretPw!",
                    os.path.join(tmp, "proof.img"), 4096, 10,
                )

            self.assertEqual(secrets_typed, [])
            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["checks"]["pkexec prompt screendump"])
            self.assertFalse(res["checks"]["pkexec prompt transcript verified"])
            ev_text = Path(tmp, "evidence-update-all.txt").read_text(encoding="utf-8")
            self.assertIn("no verified polkit prompt detected for UA_APPLY", ev_text)
            self.assertNotIn("SuperSecretPw!", ev_text)

    def test_step_update_all_deletes_throwaway_disk_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "autoupdate-uefi.qcow2")
            Path(disk).write_bytes(b"qcow2-stub")

            def fake_run_cmd(argv, **kwargs):
                Path(argv[5]).write_bytes(b"throwaway-copy")
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd), \
                 mock.patch.object(proof, "make_proof", side_effect=RuntimeError("boom")):
                res = proof.step_update_all(
                    "autoupdate-uefi", ("/c", "/v"), disk, tmp, tmp, "qa", "pw",
                    os.path.join(tmp, "proof.img"), 4096, 10,
                )
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("boom", res.get("error", ""))
            self.assertTrue(res["checks"]["throwaway disk/VARS cleaned up"])
            self.assertFalse(os.path.exists(os.path.join(tmp, "update-all-fresh.qcow2")))
            ev_text = Path(tmp, "evidence-update-all.txt").read_text(encoding="utf-8")
            self.assertIn("CHECK throwaway disk/VARS cleaned up: PASS", ev_text)
            self.assertIn("boom", ev_text)

    def test_step_update_all_preserves_cleanup_failure_on_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "autoupdate-uefi.qcow2")
            src_vars = os.path.join(tmp, "autoupdate-uefi-VARS.fd")
            proof_img = os.path.join(tmp, "proof.img")
            Path(disk).write_bytes(b"qcow2-stub")
            Path(src_vars).write_bytes(b"vars-stub")

            def fake_run_cmd(argv, **kwargs):
                Path(argv[5]).write_bytes(b"throwaway-copy")
                return subprocess.CompletedProcess(argv, 0, "", "")

            real_unlink = os.unlink
            def failing_unlink(path):
                if os.path.basename(path) == "update-all-fresh.qcow2":
                    raise PermissionError("busy")
                return real_unlink(path)

            class FailingVM:
                def __init__(self, *args, **kwargs):
                    self.stopped = False
                def start(self):
                    raise RuntimeError("boom-mid-step SecretPw!")
                def alive(self):
                    return False
                def stop(self):
                    self.stopped = True

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd), \
                 mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "write_proof_secret_files"), \
                 mock.patch.object(proof, "remove_proof_secret_files", return_value=["proof:UA_APPLY.pw (RuntimeError)"]), \
                 mock.patch.object(proof, "VM", FailingVM), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "read_proof", return_value=None), \
                 mock.patch.object(proof.os, "unlink", side_effect=failing_unlink):
                res = proof.step_update_all(
                    "autoupdate-uefi", ("/c", "/v"), disk, tmp, tmp, "qa", "SecretPw!",
                    proof_img, 4096, 10,
                )

            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["checks"]["throwaway disk/VARS cleaned up"])
            err = res.get("error", "")
            self.assertIn("boom-mid-step", err)
            self.assertIn("update-all-fresh.qcow2 (PermissionError)", err)
            self.assertIn("proof:UA_APPLY.pw (RuntimeError)", err)
            self.assertNotIn("SecretPw!", err)
            ev_text = Path(tmp, "evidence-update-all.txt").read_text(encoding="utf-8")
            self.assertIn("CHECK throwaway disk/VARS cleaned up: FAIL", ev_text)
            self.assertIn("boom-mid-step", ev_text)
            self.assertIn("update-all-fresh.qcow2 (PermissionError)", ev_text)
            self.assertIn("proof:UA_APPLY.pw (RuntimeError)", ev_text)
            self.assertNotIn("SecretPw!", ev_text)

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
                     mock.patch.object(proof, "prepare_run_credentials", return_value=("pw", os.path.join(tmp, "run-seed.img"))), \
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
                self.assertEqual(result_doc["steps"]["password_scan"]["status"], "PASS")
                self.assertEqual(
                    tuple(result_doc["steps"].keys()),
                    tuple(proof.ALL_STEP_NAMES) + ("password_scan",),
                )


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


class PrepRebaselineAndDiagTests(unittest.TestCase):
    def _prep_a_evidence(self, rebaseline_body=None):
        parts = [
            "=== SECTION: vm_tls ===\ncurl_rc=0",
            "=== SECTION: install_619 ===\nkernel-core-6.19.10-300.fc44.x86_64\ninstall_rc=0",
            "=== SECTION: grubby_set_default ===\ngrubby_rc=0",
            "=== SECTION: grubby_default_kernel ===\n" + proof.OLD_KERNEL_VMLINUZ,
        ]
        if rebaseline_body is not None:
            parts.append("=== SECTION: hardening_rebaseline ===\n" + rebaseline_body)
        parts.append(
            "=== SECTION: kernel_core_after ===\n"
            "kernel-core-6.19.10-300.fc44.x86_64\n"
            "kernel-core-7.3.8-200.fc44.x86_64"
        )
        return "\n".join(parts) + "\n"

    def _valid_rebaseline_body(self, *, include_saved=True, include_event=True, rc=0):
        lines = [
            "Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> " + proof.OLD_KERNEL_VMLINUZ,
        ]
        if include_saved:
            lines.append(
                "GRUB saved entry: 0123456789abcdef0123456789abcdef-7.3.8-200.fc44.x86_64 -> "
                "0123456789abcdef0123456789abcdef-6.19.10-300.fc44.x86_64"
            )
        if include_event:
            lines.append(
                'Last baseline event: {"time":1700000000,"event":"refreshed",'
                '"paths":["/boot/vmlinuz-7.3.8-200.fc44.x86_64"]}'
            )
        lines.append(proof.REBASELINE_PROMPT)
        lines.append("")
        lines.append("rebaseline_rc=%d" % rc)
        return "\n".join(lines)

    def test_prep_a_rebaseline_check_existing_only_and_fail_closed(self):
        # Install path is unchanged: no rebaseline check and no hardening-recovery call.
        self.assertNotIn("hardening-recovery", proof.GUEST_PREP_SET_619_INSTALL)
        self.assertNotIn("rebaseline-driver.py", proof.GUEST_PREP_SET_619_INSTALL)
        install_checks = proof.evaluate_prep_a(self._prep_a_evidence(rebaseline_body=None), 0)
        self.assertNotIn("rebaseline rc 0", install_checks)
        self.assertTrue(all(install_checks.values()))

        # Existing path requires rebaseline rc 0 and a diff limited to the default-kernel change.
        for kwargs in (
            {"include_saved": True, "include_event": True},
            {"include_saved": False, "include_event": True},
            {"include_saved": False, "include_event": False},
        ):
            checks = proof.evaluate_prep_a(
                self._prep_a_evidence(self._valid_rebaseline_body(**kwargs)),
                0,
                require_rebaseline=True,
            )
            self.assertTrue(checks["rebaseline rc 0"], kwargs)
            self.assertTrue(all(checks.values()), kwargs)

        # Nonzero or missing rebaseline_rc fails the existing path.
        for bad_body in (
            None,
            "",
            self._valid_rebaseline_body(rc=1),
            self._valid_rebaseline_body(rc=2),
            self._valid_rebaseline_body(rc=99),
            self._valid_rebaseline_body(rc=0) + "\nrebaseline_rc=0",
            self._valid_rebaseline_body(rc=0).replace("rebaseline_rc=0", ""),
        ):
            checks = proof.evaluate_prep_a(
                self._prep_a_evidence(bad_body), 0, require_rebaseline=True,
            )
            self.assertFalse(checks["rebaseline rc 0"], repr(bad_body))
            self.assertFalse(all(checks.values()))

        # Diff not limited to the default-kernel change fails even if rebaseline_rc=0.
        bad_diffs = [
            "/boot/grub2/grub.cfg [FAIL] old: aaaaaaaaaaaa (10 bytes); new: bbbbbbbbbbbb (12 bytes); rpm: grub2-common\n"
            + self._valid_rebaseline_body(rc=0),
            "No boot baseline is recorded (upgrade from 0.3.x or an interrupted migration). These boot files will be recorded:\n"
            "Default kernel: " + proof.OLD_KERNEL_VMLINUZ + "\n" + proof.REBASELINE_PROMPT + "\nrebaseline_rc=0",
            "Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> /boot/vmlinuz-6.18.0-1.fc44.x86_64\n"
            + proof.REBASELINE_PROMPT + "\nrebaseline_rc=0",
            "Default kernel: " + proof.OLD_KERNEL_VMLINUZ + " -> " + proof.OLD_KERNEL_VMLINUZ + "\n"
            + proof.REBASELINE_PROMPT + "\nrebaseline_rc=0",
            "Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> " + proof.OLD_KERNEL_VMLINUZ + "\n"
            "GRUB saved entry: abc-7.3.8-200.fc44.x86_64 -> abc-evil-entry\n"
            + proof.REBASELINE_PROMPT + "\nrebaseline_rc=0",
            "GRUB saved entry: abc-7.3.8-200.fc44.x86_64 -> abc-6.19.10-300.fc44.x86_64\n"
            + proof.REBASELINE_PROMPT + "\nrebaseline_rc=0",
            "Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> " + proof.OLD_KERNEL_VMLINUZ + "\n"
            'Last baseline event: {"time":1700000000,"event":"refused","paths":["/boot/grub2/grub.cfg"]}\n'
            + proof.REBASELINE_PROMPT + "\nrebaseline_rc=0",
            "Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> " + proof.OLD_KERNEL_VMLINUZ + "\n"
            "Unexpected extra line\n" + proof.REBASELINE_PROMPT + "\nrebaseline_rc=0",
            proof.REBASELINE_PROMPT + "\nrebaseline_rc=0",
        ]
        for body in bad_diffs:
            checks = proof.evaluate_prep_a(
                self._prep_a_evidence(body), 0, require_rebaseline=True,
            )
            self.assertFalse(checks["rebaseline rc 0"], body)

    def _write_fake_recovery(self, path: Path, body: str) -> Path:
        path.write_text("#!/usr/bin/python3\n" + body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def test_rebaseline_driver_happy_path_and_refusals(self):
        src = proof.build_guest_rebaseline_driver()
        src.encode("ascii")
        compile(src, "rebaseline-driver.py", "exec")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            driver = t / "rebaseline-driver.py"
            driver.write_text(src, encoding="ascii")

            # 1. Happy path: answers REBASELINE\n only after checking default-kernel-only diff.
            accepted = t / "accepted.txt"
            fake_ok = self._write_fake_recovery(
                t / "fake_ok.py",
                "import sys\n"
                "assert sys.argv[1:] == ['rebaseline'], sys.argv\n"
                "sys.stdout.write('Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> "
                + proof.OLD_KERNEL_VMLINUZ + "\\n')\n"
                "sys.stdout.write('GRUB saved entry: abc-7.3.8-200.fc44.x86_64 -> abc-6.19.10-300.fc44.x86_64\\n')\n"
                "sys.stdout.write('Last baseline event: {\"time\":1,\"event\":\"refreshed\",\"paths\":[]}\\n')\n"
                "sys.stdout.write('Type REBASELINE to accept: ')\n"
                "sys.stdout.flush()\n"
                "ans = sys.stdin.readline()\n"
                "open(%r, 'w', encoding='utf-8').write(ans)\n"
                "sys.exit(0 if ans == 'REBASELINE\\n' else 1)\n" % str(accepted),
            )
            res = subprocess.run(
                ["/usr/bin/python3", str(driver), "--cmd", str(fake_ok), "--timeout", "5", proof.OLD_KERNEL_VMLINUZ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(accepted.read_text(encoding="utf-8"), "REBASELINE\n")
            self.assertTrue(
                proof.validate_rebaseline_section(res.stdout + "\nrebaseline_rc=0\n", proof.OLD_KERNEL_VMLINUZ)
            )

            # 2. Boot file changed: driver must NOT send REBASELINE and must exit nonzero.
            for name, diff_text, expected_reason in (
                (
                    "changed_file",
                    "/boot/initramfs-6.19.10-300.fc44.x86_64.img [FAIL] old: aaaaaaaaaaaa (10 bytes); "
                    "new: bbbbbbbbbbbb (11 bytes); rpm: unowned or missing\n"
                    "Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> " + proof.OLD_KERNEL_VMLINUZ + "\n",
                    "unexpected_diff_line",
                ),
                (
                    "missing_baseline",
                    "No boot baseline is recorded (upgrade from 0.3.x or an interrupted migration). "
                    "These boot files will be recorded:\n"
                    "Default kernel: " + proof.OLD_KERNEL_VMLINUZ + "\n",
                    "unexpected_diff_line",
                ),
                (
                    "wrong_target",
                    "Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> /boot/vmlinuz-6.18.0-1.fc44.x86_64\n",
                    "unexpected_default_kernel",
                ),
                (
                    "bad_saved",
                    "Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> " + proof.OLD_KERNEL_VMLINUZ + "\n"
                    "GRUB saved entry: abc-7.3.8-200.fc44.x86_64 -> abc-7.3.8-200.fc44.x86_64-bad\n",
                    "unexpected_saved_entry",
                ),
                (
                    "refused_event",
                    "Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> " + proof.OLD_KERNEL_VMLINUZ + "\n"
                    'Last baseline event: {"time":1,"event":"refused","paths":[]}\n',
                    "refused_baseline_event",
                ),
            ):
                seen_file = t / ("seen_" + name + ".txt")
                fake_bad = self._write_fake_recovery(
                    t / ("fake_" + name + ".py"),
                    "import sys\n"
                    "sys.stdout.write(%r)\n"
                    "sys.stdout.write('Type REBASELINE to accept: ')\n"
                    "sys.stdout.flush()\n"
                    "ans = sys.stdin.read()\n"
                    "open(%r, 'w', encoding='utf-8').write(ans)\n"
                    "if ans != 'REBASELINE\\n':\n"
                    "    sys.stderr.write('hardening-recovery: invalid or oversized input\\n')\n"
                    "    sys.exit(1)\n"
                    "sys.exit(0)\n" % (diff_text, str(seen_file)),
                )
                bad_res = subprocess.run(
                    ["/usr/bin/python3", str(driver), "--cmd", str(fake_bad), "--timeout", "5", proof.OLD_KERNEL_VMLINUZ],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertNotEqual(bad_res.returncode, 0, name)
                self.assertEqual(seen_file.read_text(encoding="utf-8"), "", name)
                self.assertIn("rebaseline_refused: " + expected_reason, bad_res.stdout, name)

            # 3. RPM verification failure before prompt: exits nonzero with stderr preserved.
            fake_rpm_fail = self._write_fake_recovery(
                t / "fake_rpm_fail.py",
                "import sys\n"
                "sys.stderr.write('hardening-recovery: RPM verification failed\\n')\n"
                "sys.exit(1)\n",
            )
            rpm_res = subprocess.run(
                ["/usr/bin/python3", str(driver), "--cmd", str(fake_rpm_fail), "--timeout", "5", proof.OLD_KERNEL_VMLINUZ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(rpm_res.returncode, 1)
            self.assertIn("RPM verification failed", rpm_res.stdout)

            # 4. Snapshot changed after confirmation: exits nonzero.
            fake_post_fail = self._write_fake_recovery(
                t / "fake_post_fail.py",
                "import sys\n"
                "sys.stdout.write('Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> "
                + proof.OLD_KERNEL_VMLINUZ + "\\nType REBASELINE to accept: ')\n"
                "sys.stdout.flush()\n"
                "sys.stdin.readline()\n"
                "sys.stderr.write('hardening-recovery: boot files changed during review; retry\\n')\n"
                "sys.exit(1)\n",
            )
            post_res = subprocess.run(
                ["/usr/bin/python3", str(driver), "--cmd", str(fake_post_fail), "--timeout", "5", proof.OLD_KERNEL_VMLINUZ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(post_res.returncode, 1)
            self.assertIn("boot files changed during review", post_res.stdout)

            # 5. Oversized output is capped and never confirmed.
            oversized_seen = t / "oversized_seen.txt"
            fake_huge = self._write_fake_recovery(
                t / "fake_huge.py",
                "import sys\n"
                "sys.stdout.write('X' * 80000 + '\\nType REBASELINE to accept: ')\n"
                "sys.stdout.flush()\n"
                "ans = sys.stdin.read()\n"
                "open(%r, 'w', encoding='utf-8').write(ans)\n"
                "sys.exit(1)\n" % str(oversized_seen),
            )
            huge_res = subprocess.run(
                ["/usr/bin/python3", str(driver), "--cmd", str(fake_huge), "--timeout", "5", proof.OLD_KERNEL_VMLINUZ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(huge_res.returncode, 0)
            self.assertIn("rebaseline_refused: output_cap_exceeded", huge_res.stdout)
            if oversized_seen.exists():
                self.assertEqual(oversized_seen.read_text(encoding="utf-8"), "")

            # 6. Timeout kills child and exits 124.
            fake_hang = self._write_fake_recovery(
                t / "fake_hang.py",
                "import time\ntime.sleep(30)\n",
            )
            hang_res = subprocess.run(
                ["/usr/bin/python3", str(driver), "--cmd", str(fake_hang), "--timeout", "0.5", proof.OLD_KERNEL_VMLINUZ],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(hang_res.returncode, 124)
            self.assertIn("rebaseline_refused: timeout", hang_res.stdout)

    def test_prep_scripts_rebaseline_and_prep_b_verify_diagnostics_bounded(self):
        # Kernel cmdline must never add systemd.journald.forward_to_console.
        driver_src = Path(__file__).with_name("run-autoupdate-proof.py").read_text(encoding="utf-8")
        self.assertNotIn("systemd.journald.forward_to_console", driver_src)

        existing = proof.GUEST_PREP_SET_619_EXISTING
        self.assertIn("=== SECTION: hardening_rebaseline ===", existing)
        self.assertIn('rebaseline-driver.py" /boot/vmlinuz-6.19.10-300.fc44.x86_64', existing)
        self.assertIn("tail -c 65536", existing)
        self.assertIn('if [ "$grubby_rc" -eq 0 ]; then', existing)
        self.assertIn('rebaseline_rc=99', existing)

        prep_b = proof.GUEST_PREP_REMOVE_738
        self.assertIn("=== SECTION: hardening_verify_status ===", prep_b)
        self.assertIn("systemctl status avalonos-hardening-verify --no-pager", prep_b)
        self.assertIn("=== SECTION: hardening_verify_journal ===", prep_b)
        self.assertIn("journalctl -b -u avalonos-hardening-verify", prep_b)
        self.assertGreaterEqual(prep_b.count("tail -c 65536"), 2)

        # Execute wrapped prep-b.sh with stubbed binaries producing oversized status/journal.
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            fake_bin = t / "bin"
            fake_bin.mkdir()
            for name, code in (
                ("uname", "#!/bin/sh\necho 6.19.10-300.fc44.x86_64\n"),
                ("rpm", "#!/bin/sh\necho kernel-core-6.19.10-300.fc44.x86_64\n"),
                ("dnf5", "#!/bin/sh\nexit 0\n"),
                ("systemctl", "#!/usr/bin/python3\nimport sys\nsys.stdout.write('S' * 70000 + '\\n')\nsys.exit(3)\n"),
                ("journalctl", "#!/usr/bin/python3\nimport sys\nsys.stdout.write('J' * 70000 + '\\n')\nsys.exit(0)\n"),
                ("boot-baseline", "#!/bin/sh\nexit 0\n"),
            ):
                p = fake_bin / name
                p.write_text(code, encoding="utf-8")
                p.chmod(0o755)
            wrapped = proof.wrap_guest_script(proof.GUEST_PREP_REMOVE_738, "PREP_B")
            wrapped = wrapped.replace("P=/mnt/aosproof", "P=" + str(t))
            wrapped = wrapped.replace("export PATH=/usr/sbin:/usr/bin LC_ALL=C", "export PATH=" + str(fake_bin) + ":/usr/sbin:/usr/bin LC_ALL=C")
            wrapped = wrapped.replace("/usr/bin/systemctl", str(fake_bin / "systemctl"))
            wrapped = wrapped.replace("/usr/bin/journalctl", str(fake_bin / "journalctl"))
            wrapped = wrapped.replace("/usr/bin/dnf5", str(fake_bin / "dnf5"))
            wrapped = wrapped.replace("/usr/libexec/avalonos/boot-baseline", str(fake_bin / "boot-baseline"))
            wrapped = wrapped.replace("sync || rc=1", ":").replace('sync -f "$P" || rc=1', ":")
            res = subprocess.run(["/bin/bash"], input=wrapped, text=True, capture_output=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)
            ev_b = (t / "PREP_B.txt").read_text(encoding="utf-8")
            sec = proof.parse_sections(ev_b)
            self.assertEqual(sec["hardening_verify_status"].count("S"), 65535)
            self.assertIn("verify_status_rc=3 tail_rc=0", sec["hardening_verify_status"])
            self.assertEqual(sec["hardening_verify_journal"].count("J"), 65535)
            self.assertIn("verify_journal_rc=0 tail_rc=0", sec["hardening_verify_journal"])
            checks = proof.evaluate_prep_b(ev_b, 0)
            self.assertTrue(all(checks.values()), checks)

        # Execute wrapped prep-a-existing.sh end to end (happy path and grubby failure skip).
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            fake_bin = t / "bin"
            fake_bin.mkdir()
            (t / "TLS.txt").write_text("curl_rc=0\n", encoding="utf-8")
            marker = t / "recovery_called"
            fake_rec = self._write_fake_recovery(
                t / "fake_rec.py",
                (
                    "import sys\n"
                    "open(%r, 'w', encoding='utf-8').write('called\\n')\n"
                    "sys.stdout.write('Default kernel: /boot/vmlinuz-7.3.8-200.fc44.x86_64 -> "
                    + proof.OLD_KERNEL_VMLINUZ + "\\n')\n"
                    "sys.stdout.write('GRUB saved entry: abc-7.3.8-200.fc44.x86_64 -> abc-6.19.10-300.fc44.x86_64\\n')\n"
                    "sys.stdout.write('Last baseline event: {\"time\":1,\"event\":\"refreshed\",\"paths\":[]}\\n')\n"
                    "sys.stdout.write('Type REBASELINE to accept: ')\n"
                    "sys.stdout.flush()\n"
                    "sys.exit(0 if sys.stdin.readline() == 'REBASELINE\\n' else 1)\n"
                ) % str(marker),
            )
            driver_src = proof.build_guest_rebaseline_driver().replace(
                'HARDENING_RECOVERY_BIN = "/usr/libexec/avalonos/hardening-recovery"',
                "HARDENING_RECOVERY_BIN = %r" % str(fake_rec),
            )
            (t / "rebaseline-driver.py").write_text(driver_src, encoding="utf-8")
            for name, code in (
                ("uname", "#!/bin/sh\necho 7.3.8-200.fc44.x86_64\n"),
                ("rpm", "#!/bin/sh\necho kernel-core-6.19.10-300.fc44.x86_64\n"),
                ("grubby", "#!/bin/sh\nif [ \"$1\" = '--default-kernel' ]; then echo " + proof.OLD_KERNEL_VMLINUZ + "; fi\nexit 0\n"),
            ):
                p = fake_bin / name
                p.write_text(code, encoding="utf-8")
                p.chmod(0o755)
            wrapped = proof.wrap_guest_script(proof.GUEST_PREP_SET_619_EXISTING, "PREP_A")
            wrapped = wrapped.replace("P=/mnt/aosproof", "P=" + str(t))
            wrapped = wrapped.replace("export PATH=/usr/sbin:/usr/bin LC_ALL=C", "export PATH=" + str(fake_bin) + ":/usr/sbin:/usr/bin LC_ALL=C")
            wrapped = wrapped.replace("/usr/sbin/grubby", str(fake_bin / "grubby"))
            wrapped = wrapped.replace("sync || rc=1", ":").replace('sync -f "$P" || rc=1', ":")
            res = subprocess.run(["/bin/bash"], input=wrapped, text=True, capture_output=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(marker.is_file())
            ev_a = (t / "PREP_A.txt").read_text(encoding="utf-8")
            checks_a = proof.evaluate_prep_a(ev_a, 0, require_rebaseline=True)
            self.assertTrue(checks_a["rebaseline rc 0"], ev_a)
            self.assertTrue(all(checks_a.values()), checks_a)

            # When grubby --set-default fails, rebaseline is skipped with rebaseline_rc=99.
            marker.unlink()
            (fake_bin / "grubby").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            res2 = subprocess.run(["/bin/bash"], input=wrapped, text=True, capture_output=True, timeout=15)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertFalse(marker.exists())
            ev_a2 = (t / "PREP_A.txt").read_text(encoding="utf-8")
            checks_a2 = proof.evaluate_prep_a(ev_a2, 0, require_rebaseline=True)
            self.assertFalse(checks_a2["rebaseline rc 0"])
            self.assertIn("rebaseline_rc=99", ev_a2)

    def test_serial_tail_helper_bounds_symlinks_and_secret_masking(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            missing = t / "missing.log"
            self.assertEqual(proof.read_serial_tail(str(missing)), "(serial console log not found)")

            empty = t / "empty.log"
            empty.write_bytes(b"")
            self.assertEqual(proof.read_serial_tail(str(empty)), "(serial console log empty)")

            small = t / "small.log"
            small.write_bytes(b"boot line 1\x00\nsecret=ThrowAwayPw!\n")
            diag = proof.format_serial_console_diag(str(small), "ThrowAwayPw!")
            self.assertIn("=== SECTION: serial_console ===", diag)
            self.assertIn("boot line 1\n", diag)
            self.assertNotIn("ThrowAwayPw!", diag)
            self.assertIn("[REDACTED]", diag)

            big = t / "big.log"
            big.write_bytes(b"A" * 10000 + b"B" * proof.SERIAL_TAIL_CAP)
            tail = proof.read_serial_tail(str(big))
            self.assertIn("(truncated to last %d bytes)" % proof.SERIAL_TAIL_CAP, tail)
            self.assertNotIn("A", tail)
            self.assertEqual(tail.count("B"), proof.SERIAL_TAIL_CAP)

            link = t / "link.log"
            link.symlink_to(small)
            with mock.patch.object(proof, "log"):
                self.assertIn("unavailable", proof.read_serial_tail(str(link)))

    def test_step_prep_downgrade_existing_rebaseline_and_serial_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            proof_img = str(out / "proof.img")
            disk = str(out / "disk.qcow2")

            class StubVM:
                def __init__(self, name, fw_pair, disk_p, out_dir, tag, extra, proof_p, kit, mem_mb, seed_image=None):
                    self.tag = tag
                    self.out = out_dir
                    self.ser = os.path.join(out_dir, "serial-%s.log" % tag)
                    self.lines = []
                    self._alive = True

                def start(self):
                    Path(self.ser).write_text("serial output for %s\n" % self.tag, encoding="utf-8")

                def stop(self):
                    self._alive = False

                def alive(self):
                    return self._alive

                def line(self, text, *, secret=False):
                    self.lines.append(text)

                def wait_exit(self, timeout):
                    return 0

            # Case 1: Boot A rebaseline rc nonzero -> fails at boot A without rebooting.
            ev_a_fail = self._prep_a_evidence(self._valid_rebaseline_body(rc=2))
            created = []

            def make_vm(*args, **kwargs):
                vm = StubVM(*args, **kwargs)
                created.append(vm)
                return vm

            with mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "VM", side_effect=make_vm), \
                 mock.patch.object(proof.time, "sleep"), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "sudo_auth_vt"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "run_guest", return_value=(True, "")), \
                 mock.patch.object(proof, "wait_done", return_value=(True, "")), \
                 mock.patch.object(proof, "read_proof", return_value=ev_a_fail), \
                 mock.patch.object(proof, "read_proof_final", return_value=ev_a_fail):
                res = proof.step_prep_downgrade(
                    "vm", ("code", "vars"), disk, "/kit", str(out), "all",
                    "qa", "pw", proof_img, 4096, 1, install_619=False,
                )
            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["checks"]["rebaseline rc 0"])
            self.assertEqual(len(created), 1)
            self.assertNotIn("sudo systemctl reboot", created[0].lines)

            # Case 2: Boot A passes, Boot B guest script never starts -> serial captured, prep_b evidence present stays FAIL.
            ev_a_ok = self._prep_a_evidence(self._valid_rebaseline_body(rc=0))
            created.clear()
            run_guest_answers = [(True, ""), (False, "guest script never started"), (False, "guest script never started")]

            def fake_read(_p, name):
                return ev_a_ok if name == "PREP_A.txt" else None

            with mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "VM", side_effect=make_vm), \
                 mock.patch.object(proof.time, "sleep"), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "sudo_auth_vt"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "run_guest", side_effect=run_guest_answers), \
                 mock.patch.object(proof, "wait_done", return_value=(True, "")), \
                 mock.patch.object(proof, "read_proof", side_effect=fake_read), \
                 mock.patch.object(proof, "read_proof_final", side_effect=fake_read):
                res = proof.step_prep_downgrade(
                    "vm", ("code", "vars"), disk, "/kit", str(out), "all",
                    "qa", "pw", proof_img, 4096, 1, install_619=False,
                )
            self.assertEqual(res["status"], "FAIL")
            self.assertTrue(res["checks"]["bootA: rebaseline rc 0"])
            self.assertFalse(res["checks"]["bootB: prep_b evidence present"])
            ev_b_file = (out / "evidence-prep-all-remove738.txt").read_text(encoding="utf-8")
            self.assertIn("=== SECTION: serial_console ===", ev_b_file)
            self.assertIn("serial output for prep-all-remove738", ev_b_file)
            self.assertIn("CHECK prep_b evidence present: FAIL", ev_b_file)

            # Case 3: Boot A guest script never starts -> serial captured in boot A evidence, prep_a evidence present stays FAIL.
            created.clear()
            with mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "VM", side_effect=make_vm), \
                 mock.patch.object(proof.time, "sleep"), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "sudo_auth_vt"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "run_guest", return_value=(False, "guest script never started")), \
                 mock.patch.object(proof, "read_proof", return_value=None), \
                 mock.patch.object(proof, "read_proof_final", return_value=None):
                res = proof.step_prep_downgrade(
                    "vm", ("code", "vars"), disk, "/kit", str(out), "all",
                    "qa", "pw", proof_img, 4096, 1, install_619=False,
                )
            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["checks"]["prep_a evidence present"])
            ev_a_file = (out / "evidence-prep-all-set619.txt").read_text(encoding="utf-8")
            self.assertIn("=== SECTION: serial_console ===", ev_a_file)
            self.assertIn("serial output for prep-all-set619", ev_a_file)
            self.assertIn("CHECK prep_a evidence present: FAIL", ev_a_file)

            # Case 4: Install path (install_619=True) passes without rebaseline section and records serial in boot B.
            ev_a_install = self._prep_a_evidence(rebaseline_body=None)
            ev_b_ok = (
                "=== SECTION: uname ===\n6.19.10-300.fc44.x86_64\n"
                "=== SECTION: hardening_verify_status ===\nactive\nverify_status_rc=0 tail_rc=0\n"
                "=== SECTION: hardening_verify_journal ===\nverified\nverify_journal_rc=0 tail_rc=0\n"
                "=== SECTION: remove_738 ===\nremove_rc=0\n"
                "=== SECTION: kernel_core_after ===\nkernel-core-6.19.10-300.fc44.x86_64\n"
                "=== SECTION: boot_baseline ===\nbaseline_rc=0\n"
            )
            created.clear()

            def fake_read_install(_p, name):
                return ev_a_install if name == "PREP_A.txt" else ev_b_ok

            with mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "VM", side_effect=make_vm), \
                 mock.patch.object(proof.time, "sleep"), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "sudo_auth_vt"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "run_guest", return_value=(True, "")), \
                 mock.patch.object(proof, "wait_done", return_value=(True, "")), \
                 mock.patch.object(proof, "read_proof", side_effect=fake_read_install), \
                 mock.patch.object(proof, "read_proof_final", side_effect=fake_read_install):
                res = proof.step_prep_downgrade(
                    "vm", ("code", "vars"), disk, "/kit", str(out), "security",
                    "qa", "pw", proof_img, 4096, 1, install_619=True,
                )
            self.assertEqual(res["status"], "PASS", res)
            self.assertNotIn("bootA: rebaseline rc 0", res["checks"])
            ev_b_sec = (out / "evidence-prep-security-remove738.txt").read_text(encoding="utf-8")
            self.assertIn("=== SECTION: serial_console ===", ev_b_sec)
            self.assertIn("serial output for prep-security-remove738", ev_b_sec)


class V045bExtensionsTests(unittest.TestCase):
    def test_arg_parser_optional_flags_defaults_and_step_ordering(self):
        ap = proof.build_arg_parser("/kit")
        args_default = ap.parse_args([])
        self.assertFalse(args_default.upgraded_040)
        self.assertFalse(args_default.stock_units)
        self.assertFalse(args_default.autoupdate_avalonos_repo)
        self.assertIsNone(args_default.avalonos_bump_repo_dir)
        self.assertIsNone(args_default.avalonos_test_pkg)
        self.assertEqual(args_default.u040_held_old_version, "0.4.0")
        self.assertEqual(proof.resolve_active_step_names(args_default), proof.ALL_STEP_NAMES)

        args_all = ap.parse_args([
            "--upgraded-040",
            "--stock-units",
            "--autoupdate-avalonos-repo",
            "--avalonos-bump-repo-dir", "/tmp/bump",
            "--avalonos-test-pkg", "avalonos-docs",
            "--u040-held-old-version", "0.1.0",
        ])
        self.assertTrue(args_all.upgraded_040)
        self.assertTrue(args_all.stock_units)
        self.assertTrue(args_all.autoupdate_avalonos_repo)
        self.assertEqual(args_all.avalonos_bump_repo_dir, "/tmp/bump")
        self.assertEqual(args_all.avalonos_test_pkg, "avalonos-docs")
        self.assertEqual(args_all.u040_held_old_version, "0.1.0")
        expected_steps = (
            "fresh_install",
            "fresh_boot",
            "update_all",
            "autoupdate_avalonos_repo",
            "prep_security",
            "mode_security",
            "post_reboot_security",
            "prep_all",
            "mode_all",
            "post_reboot_all",
            "stock_units",
            "upgraded_040",
        )
        self.assertEqual(proof.resolve_active_step_names(args_all), expected_steps)

        # Invalid package names fail closed with exit code 2.
        for bad_pkg in (";rm -rf /", "-bad", "pkg space", "../evil"):
            self.assertEqual(proof.main(["--avalonos-test-pkg=" + bad_pkg]), 2)

    def test_check_host_prereqs_v040_and_bump_repo_conditional(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                "iso/f/AvalonOS-netinst-x86_64-TEST.iso",
                "boot/f/vmlinuz",
                "boot/f/initrd.img",
                "boot/f/cmdline.txt",
                "repo/repodata/repomd.xml",
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("x", encoding="ascii")
            code = root / "OVMF_CODE.fd"
            vars_ = root / "OVMF_VARS.fd"
            code.write_text("c", encoding="ascii")
            vars_.write_text("v", encoding="ascii")

            with mock.patch.object(proof, "REQUIRED_TOOLS", ()), \
                 mock.patch.object(proof, "OVMF_PATHS", ((str(code), str(vars_)),)), \
                 mock.patch.object(proof.os, "access", return_value=True):
                # Without upgraded_040, missing v040 files are not required.
                self.assertEqual(
                    proof.check_host_prereqs(str(root), str(root / "repo")),
                    (str(code), str(vars_)),
                )
                # Kit seed/pw.txt and seed/seed.img are not required.
                self.assertEqual(
                    proof.check_host_prereqs(str(root), str(root / "repo")),
                    (str(code), str(vars_)),
                )
                # With upgraded_040, missing v040 ISO/boot files fail prereqs.
                self.assertIsNone(
                    proof.check_host_prereqs(str(root), str(root / "repo"), upgraded_040=True),
                )
                for rel in (
                    "iso/v040/AvalonOS-netinst-x86_64-TEST.iso",
                    "boot/v040/vmlinuz",
                    "boot/v040/initrd.img",
                    "boot/v040/cmdline.txt",
                ):
                    p = root / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text("x", encoding="ascii")
                self.assertEqual(
                    proof.check_host_prereqs(str(root), str(root / "repo"), upgraded_040=True),
                    (str(code), str(vars_)),
                )
                # Invalid bump repo dir fails closed; valid one passes.
                self.assertIsNone(
                    proof.check_host_prereqs(
                        str(root), str(root / "repo"),
                        avalonos_bump_repo_dir=str(root / "missing-bump"),
                    ),
                )
                bump = root / "bump/repo/44/x86_64/repodata/repomd.xml"
                bump.parent.mkdir(parents=True, exist_ok=True)
                bump.write_text("<repomd/>", encoding="ascii")
                self.assertEqual(
                    proof.check_host_prereqs(
                        str(root), str(root / "repo"),
                        avalonos_bump_repo_dir=str(root / "bump"),
                    ),
                    (str(code), str(vars_)),
                )

    def test_new_guest_scripts_ascii_valid_bash_and_no_reboot(self):
        pairs = (
            (proof.build_guest_u040_upgrade_script(), "UPG_UPGRADE"),
            (proof.build_guest_u040_pre_script(), "UPG_PRE"),
            (proof.build_guest_u040_sc_script(), "UPG_SC"),
            (proof.build_guest_u040_post_script(), "UPG_POST"),
            (proof.build_guest_su_prep_script(), "SU_PREP"),
            (proof.build_guest_autoupdate_set_script("SU_SET_OFF", "off", "set_off_prompt_state"), "SU_SET_OFF"),
            (proof.build_guest_su_run_off_script(), "SU_RUN_OFF"),
            (proof.build_guest_autoupdate_set_script("SU_SET_SEC", "security", "set_sec_prompt_state"), "SU_SET_SEC"),
            (proof.build_guest_su_run_mode_script("security", "dnf5-automatic.service", "SEC"), "SU_RUN_SEC"),
            (proof.build_guest_su_run_mode_script("security", "dnf-automatic.service", "SECDNF"), "SU_RUN_SECDNF"),
            (proof.build_guest_autoupdate_set_script("SU_SET_ALL", "all", "set_all_prompt_state"), "SU_SET_ALL"),
            (proof.build_guest_su_run_mode_script("all", "dnf-automatic.service", "ALL"), "SU_RUN_ALL"),
            (proof.build_guest_su_run_mode_script("all", "dnf5-automatic.service", "ALLDNF5"), "SU_RUN_ALLDNF5"),
            (proof.build_guest_su_collect_script(), "SU_COLLECT"),
            (proof.build_guest_ar_prep_script(), "AR_PREP"),
            (proof.build_guest_autoupdate_set_script("AR_SET_ALL", "all", "ar_set_all_prompt_state"), "AR_SET_ALL"),
            (proof.build_guest_ar_run_ok_script(), "AR_RUN_OK"),
            (proof.build_guest_ar_run_unreach_script(), "AR_RUN_UNREACH"),
            (proof.build_guest_ar_collect_script(), "AR_COLLECT"),
        )
        for body, marker in pairs:
            script = proof.wrap_guest_script(body, marker)
            script.encode("ascii")
            res = subprocess.run(["/bin/bash", "-n"], input=script, text=True, capture_output=True, timeout=10)
            self.assertEqual(res.returncode, 0, f"{marker}: {res.stderr}")
            self.assertIn("trap finish EXIT", script)
            self.assertIn(f"{marker}.started", script)
            self.assertIn(f"{marker}.done", script)
            self.assertNotIn("systemctl reboot", script)
            self.assertNotIn("systemctl poweroff", script)

        driver_src = proof.build_guest_sc_ui_pty_driver()
        driver_src.encode("ascii")
        compile(driver_src, "sc-ui-pty-driver.py", "exec")
        compile(proof.build_guest_ar_effective_py(), "ar-effective.py", "exec")
        self.assertNotIn("absent", proof.build_guest_su_run_off_script())
        self.assertNotIn("absent", proof.build_guest_su_run_mode_script("security", "dnf-automatic.service", "SECDNF"))
        mode_pre = inspect.getsource(proof.make_proof)
        self.assertIn("chown root:qa", mode_pre)
        self.assertIn("chmod 1775", mode_pre)
        self.assertIn("chmod 0644", mode_pre)
        set_body = proof.build_guest_autoupdate_set_script("SU_SET_OFF", "off", "set_off_prompt_state")
        self.assertNotIn("chmod 1775", set_body)

    def test_repo_server_reachability_toggle_and_repo_dir_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_a = root / "repo-a"
            repo_b = root / "repo-b"
            (repo_a / "repodata").mkdir(parents=True)
            (repo_b / "repo" / "44" / "x86_64" / "repodata").mkdir(parents=True)
            (repo_a / "repodata" / "repomd.xml").write_bytes(b"REPO_A")
            (repo_b / "repo" / "44" / "x86_64" / "repodata" / "repomd.xml").write_bytes(b"REPO_B")
            out = root / "out"
            out.mkdir()
            with mock.patch.object(proof, "HTTPS_PORT", 0):
                server = proof.make_tls_server(str(repo_a), str(out))
            server.start()
            try:
                ctx = ssl.create_default_context(cafile=str(out / "tls" / "ca.pem"))
                ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT

                def fetch() -> bytes:
                    conn = http.client.HTTPSConnection("127.0.0.1", server.port, context=ctx, timeout=5)
                    conn.connect = lambda orig=conn.connect: None
                    raw = socket.create_connection(("127.0.0.1", server.port), timeout=5)
                    conn.sock = ctx.wrap_socket(raw, server_hostname="avalonwavesoftware.github.io")
                    try:
                        conn.request("GET", "/AvalonOS/repo/44/x86_64/repodata/repomd.xml")
                        resp = conn.getresponse()
                        self.assertEqual(resp.status, 200)
                        return resp.read()
                    finally:
                        conn.close()

                self.assertEqual(fetch(), b"REPO_A")
                prev = server.set_repo_dir(str(repo_b))
                self.assertEqual(prev, os.path.realpath(str(repo_a)))
                self.assertEqual(fetch(), b"REPO_B")

                server.set_reachable(False)
                with self.assertRaises((OSError, ssl.SSLError, http.client.HTTPException)):
                    fetch()

                server.set_reachable(True)
                self.assertEqual(fetch(), b"REPO_B")
            finally:
                server.stop()

    def test_evaluate_avalonos_repo_config_and_libdnf5_perms_fail_closed(self):
        good_repo = (
            "[avalonos]\n"
            "name=AvalonOS $releasever - $basearch\n"
            "baseurl=https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/\n"
            "enabled=1\n"
            "gpgcheck=1\n"
            "repo_gpgcheck=1\n"
            "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-test\n"
            "sslverify=1\n"
        )
        self.assertTrue(proof.evaluate_avalonos_repo_config(good_repo, require_enabled=True))
        self.assertFalse(proof.evaluate_avalonos_repo_config(good_repo.replace("gpgcheck=1", "gpgcheck=0")))
        self.assertFalse(proof.evaluate_avalonos_repo_config(good_repo.replace("repo_gpgcheck=1", "repo_gpgcheck=0")))
        self.assertFalse(proof.evaluate_avalonos_repo_config(good_repo.replace("sslverify=1", "sslverify=0")))
        self.assertFalse(proof.evaluate_avalonos_repo_config(good_repo.replace("RPM-GPG-KEY-avalonos-test", "RPM-GPG-KEY-other")))
        self.assertFalse(proof.evaluate_avalonos_repo_config(good_repo.replace("enabled=1", "enabled=0"), require_enabled=True))
        self.assertTrue(proof.evaluate_avalonos_repo_config(good_repo.replace("enabled=1", "enabled=0"), require_enabled=False))
        self.assertFalse(proof.evaluate_avalonos_repo_config(good_repo + "\n[avalonos]\ngpgcheck=1\n"))

        good_perms = "\n".join([
            "ROOT dir 0 0 755 /usr/lib/sysimage/libdnf5",
            "ENTRY dir 0 0 755 comps_groups",
            "ENTRY file 0 0 644 environments.toml",
            "ENTRY file 0 0 644 packages.toml",
            "ENTRY file 0 0 644 transaction_history.sqlite",
        ])
        self.assertTrue(proof.evaluate_libdnf5_perms(good_perms))
        self.assertFalse(proof.evaluate_libdnf5_perms(good_perms.replace("644 packages.toml", "640 packages.toml")))
        self.assertFalse(proof.evaluate_libdnf5_perms(good_perms.replace("0 0 644 packages.toml", "1000 1000 644 packages.toml")))
        self.assertFalse(proof.evaluate_libdnf5_perms(good_perms.replace("755 /usr/lib/sysimage/libdnf5", "750 /usr/lib/sysimage/libdnf5")))
        self.assertFalse(proof.evaluate_libdnf5_perms(good_perms + "\nENTRY link 0 0 777 badlink"))
        self.assertFalse(proof.evaluate_libdnf5_perms(good_perms.replace("ENTRY file 0 0 644 packages.toml\n", "")))

    def test_journal_matchers_fail_closed(self):
        self.assertTrue(proof.journal_has_autoupdate_ok("Dec 13 avalonos-autoupdate: AVALONOS_AUTOUPDATE_OK mode=all"))
        self.assertTrue(proof.journal_has_autoupdate_ok("Dec 14 10:13:07 avalonos avalonos-autoupdate[3106]: AVALONOS_AUTOUPDATE result=ok mode=all reboot_pending=false"))
        self.assertTrue(proof.journal_has_autoupdate_ok("AVALONOS_AUTOUPDATE result=ok mode=security reboot_pending=false"))
        self.assertFalse(proof.journal_has_autoupdate_ok("AVALONOS_AUTOUPDATE result=failed mode=all"))
        self.assertFalse(proof.journal_has_autoupdate_ok("AVALONOS_AUTOUPDATE result=refused mode=all"))
        self.assertFalse(proof.journal_has_autoupdate_ok("AVALONOS_AUTOUPDATE_FAIL repo=avalonos"))
        for bad in ("fake-AVALONOS_AUTOUPDATE_OK", "AVALONOS_AUTOUPDATE_OK.fake",
                    "fake-AVALONOS_AUTOUPDATE result=ok mode=all",
                    "AVALONOS_AUTOUPDATE result=ok mode=all-fake",
                    "AVALONOS_AUTOUPDATE result=ok mode=security.fake"):
            self.assertFalse(proof.journal_has_autoupdate_ok(bad))
        for bad in ("fake-AVALONOS_AUTOUPDATE_FAIL step=update reason=avalonos-repository",
                    "AVALONOS_AUTOUPDATE_FAIL.fake step=update reason=avalonos-repository",
                    "AVALONOS_AUTOUPDATE_FAIL step=update reason=avalonos-repository.fake",
                    "AVALONOS_AUTOUPDATE_FAIL fake-repo=avalonos"):
            self.assertFalse(proof.journal_has_autoupdate_fail_avalonos(bad))

        self.assertTrue(proof.journal_has_autoupdate_fail_avalonos("Dec 14 10:13:31 avalonos avalonos-autoupdate[3619]: AVALONOS_AUTOUPDATE_FAIL step=update reason=metadata-refresh-refused rc=none"))
        self.assertTrue(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_FAIL step=update reason=avalonos-repository rc=1"))
        self.assertFalse(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_FAIL step=config reason=metadata-refresh-refused rc=none"))
        self.assertFalse(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_FAIL step=update reason=metadata-refresh-refusedX rc=none"))
        self.assertTrue(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_FAIL mode=all repo=avalonos unreachable"))
        self.assertTrue(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_FAIL repository='avalonos'"))
        self.assertFalse(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_FAIL failed refreshing 'avalonos'"))
        self.assertFalse(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_FAIL reason=avalonos-autoupdate-failed"))
        self.assertFalse(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_FAIL repo=fedora"))
        # Must NOT match merely because 'avalonos' is a substring of AVALONOS_AUTOUPDATE_FAIL.
        self.assertFalse(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_FAIL mode=all reason=timeout"))
        self.assertFalse(proof.journal_has_autoupdate_fail_avalonos("AVALONOS_AUTOUPDATE_OK repo=avalonos"))

        self.assertTrue(proof.journal_has_stock_refusal("AVALONOS_AUTOUPDATE result=refused reason=stock-unit mode=off reboot_pending=false"))
        self.assertFalse(proof.journal_has_stock_refusal("AVALONOS_AUTOUPDATE result=refused mode=off reboot_pending=false"))
        self.assertFalse(proof.journal_has_stock_refusal("AVALONOS_AUTOUPDATE result=ok mode=security reboot_pending=false"))

        self.assertTrue(proof.journal_has_stock_runner_ok("AVALONOS_AUTOUPDATE result=ok mode=security reboot_pending=false", "security"))
        self.assertTrue(proof.journal_has_stock_runner_ok("AVALONOS_AUTOUPDATE_OK mode=all reboot_pending=false", "all"))
        self.assertFalse(proof.journal_has_stock_runner_ok("AVALONOS_AUTOUPDATE result=ok mode=all reboot_pending=false", "security"))
        self.assertFalse(proof.journal_has_stock_runner_ok("AVALONOS_AUTOUPDATE result=failed mode=all", "all"))

    def test_evaluate_upgraded_040_upgrade_and_evidence_pass_and_fail_closed(self):
        repo_conf = (
            "[avalonos]\n"
            "enabled=1\n"
            "gpgcheck=1\n"
            "repo_gpgcheck=1\n"
            "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-test\n"
            "sslverify=1\n"
        )
        upg_ev = "\n".join([
            "=== SECTION: vm_tls ===", "curl_rc=0",
            "=== SECTION: avalonos_before ===",
            "avalonos-0.4.0-1.fc44.noarch",
            "avalonos-rs-0.4.0-1.fc44.x86_64",
            "avalonos-integrity-0.4.0-1.fc44.noarch",
            "=== SECTION: held_pkg_before ===",
            "avalonos-docs-0.4.0-1.fc44.noarch",
            "held_before_truncated=0",
            "held_before_rc=0",
            "held_before_reader_rc=0",
            "=== SECTION: avalonos_repo_before ===", repo_conf.replace("enabled=1", "enabled=0"),
            "=== SECTION: cli_upgrade ===", "upgrade_rc=0",
            "=== SECTION: avalonos_after ===",
            "avalonos-0.4.5-2.fc44.noarch",
            "avalonos-rs-0.4.5-2.fc44.x86_64",
            "avalonos-integrity-0.4.5-2.fc44.noarch",
            "=== SECTION: held_pkg_after ===",
            "avalonos-docs-0.4.0-1.fc44.noarch",
            "held_after_truncated=0",
            "held_after_rc=0",
            "held_after_reader_rc=0",
            "=== SECTION: avalonos_repo_after ===", repo_conf,
            "=== SECTION: boot_baseline ===", "baseline_rc=0",
        ])
        upg_checks = proof.evaluate_upgraded_040_upgrade(upg_ev, 0)
        self.assertTrue(all(upg_checks.values()), upg_checks)
        self.assertFalse(proof.evaluate_upgraded_040_upgrade(upg_ev.replace("gpgcheck=1", "gpgcheck=0"), 0)["avalonos repo gpgcheck and repo_gpgcheck 1"])
        self.assertFalse(proof.evaluate_upgraded_040_upgrade(upg_ev.replace("0.4.5-2", "0.4.0-1"), 0)["upgraded to 0.4.5 avalonos packages"])
        self.assertFalse(
            proof.evaluate_upgraded_040_upgrade(
                upg_ev.replace(
                    "avalonos-docs-0.4.0-1.fc44.noarch\nheld_after_truncated=0",
                    "avalonos-docs-0.4.5-2.fc44.noarch\nheld_after_truncated=0",
                ),
                0,
            )["held-back avalonos-docs still 0.4.0"]
        )

        boot_id = "11111111-2222-3333-4444-555555555555"
        boot_hex = boot_id.replace("-", "")
        sc_res = json.dumps({
            "status": "ok",
            "ui_count_before": 3,
            "ui_count_after": 0,
            "result_complete": True,
            "rpm_updated": 3,
            "rpm_failed": 0,
            "list_prompt_state": "prompt_seen",
            "plan_prompt_state": "prompt_seen",
            "apply_prompt_state": "prompt_seen",
            "list_post_prompt_state": "not_needed_cached",
            "app_exit_rc": 0,
        })
        hist_entry = json.dumps({"verb": "update-all", "result": "ok", "outcome": {"rpm": {"updated": 3, "failed": 0}}})
        transcript = (
            "--- UPG_LIST ---\n"
            "==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\n"
            "Password: \n"
            "--- UPG_PLAN ---\n"
            "==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\n"
            "Password: \n"
            "--- UPG_APPLY ---\n"
            "==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\n"
            "Password: \n"
        )
        post_ev = "\n".join([
            "=== SECTION: boot_id_before ===", boot_id,
            "=== SECTION: list_boots_before ===", f" 0 {boot_hex} Sun 2026-12-13",
            "=== SECTION: avalonos_rpm ===",
            "avalonos-0.4.5-2.fc44.noarch",
            "avalonos-rs-0.4.5-2.fc44.x86_64",
            "avalonos-integrity-0.4.5-2.fc44.noarch",
            "avalonos-docs-0.4.5-2.fc44.noarch",
            "avalonos_rpm_truncated=0",
            "avalonos_rpm_rc=0",
            "avalonos_rpm_reader_rc=0",
            "=== SECTION: avalonos_repo ===", repo_conf,
            "=== SECTION: pre_counts ===",
            "root_rc=100\nroot_count=3\nrepolist_rc=0",
            "=== SECTION: sc_driver_rc ===", "sc_driver_rc=0",
            "=== SECTION: sc_result_json ===", sc_res,
            "=== SECTION: prompt_transcript ===", transcript,
            "=== SECTION: post_check_update ===", "post_root_rc=0\npost_repolist_rc=0",
            "=== SECTION: history_before ===", "history_count_before=1",
            "=== SECTION: history_after ===", "history_count_after=2",
            "=== SECTION: history_tail ===", hist_entry,
            "=== SECTION: libdnf5_perms ===",
            "ROOT dir 0 0 755 /usr/lib/sysimage/libdnf5",
            "ENTRY file 0 0 644 packages.toml",
            "ENTRY file 0 0 644 system.toml",
            "=== SECTION: cis_umask ===", "umask_ok=1",
            "=== SECTION: getenforce ===", "Enforcing",
            "=== SECTION: boot_baseline ===", "baseline_rc=0",
            "=== SECTION: boot_id_after ===", boot_id,
            "=== SECTION: list_boots_after ===", f" 0 {boot_hex} Sun 2026-12-13",
        ])
        shots = {stage: True for stage in proof.U040_SC_STAGE_PNGS}
        checks = proof.evaluate_upgraded_040_evidence(post_ev, True, shots, cleanup_ok=True)
        self.assertTrue(all(checks.values()), checks)
        self.assertNotIn("non-root dnf5 check-update matches root", checks)
        self.assertTrue(checks["post-run root check-update 0 pending"])

        # Fail closed on count mismatch, bad libdnf5 mode, missing/wrong UPG_LIST/UPG_PLAN/UPG_APPLY prompt,
        # missing screenshot, or bad cleanup.
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(post_ev.replace('"ui_count_before": 3', '"ui_count_before": 0'), True, shots)["Software Center Updates count equals root count"]
        )
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(post_ev.replace("644 system.toml", "640 system.toml"), True, shots)["libdnf5 dir 0755 and all direct files 0644 owned root"]
        )
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(
                post_ev.replace('"list_prompt_state": "prompt_seen"', '"list_prompt_state": "not_run"'), True, shots
            )["Software Center polkit prompts verified"]
        )
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(
                post_ev.replace(
                    "--- UPG_LIST ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====",
                    "--- UPG_LIST ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====",
                ),
                True,
                shots,
            )["Software Center polkit prompts verified"]
        )
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(
                post_ev.replace(
                    "--- UPG_LIST ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\nPassword: \n",
                    "",
                ),
                True,
                shots,
            )["Software Center polkit prompts verified"]
        )
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(
                post_ev.replace(
                    "--- UPG_PLAN ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====",
                    "--- UPG_PLAN ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====",
                ),
                True,
                shots,
            )["Software Center polkit prompts verified"]
        )
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(
                post_ev.replace(
                    "--- UPG_APPLY ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====",
                    "--- UPG_APPLY ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====",
                ),
                True,
                shots,
            )["Software Center polkit prompts verified"]
        )
        # Uncached post-update list path: prompt_seen with valid UPG_LIST_POST transcript passes.
        post_ev_uncached = post_ev.replace(
            '"list_post_prompt_state": "not_needed_cached"',
            '"list_post_prompt_state": "prompt_seen"',
        ).replace(
            transcript,
            transcript
            + "--- UPG_LIST_POST ---\n"
            + "==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\n"
            + "Password: \n",
        )
        self.assertTrue(all(proof.evaluate_upgraded_040_evidence(post_ev_uncached, True, shots, cleanup_ok=True).values()))
        # Uncached post-update list path fails closed on missing or wrong-action UPG_LIST_POST transcript.
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(
                post_ev.replace('"list_post_prompt_state": "not_needed_cached"', '"list_post_prompt_state": "prompt_seen"'),
                True,
                shots,
            )["Software Center polkit prompts verified"]
        )
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(
                post_ev_uncached.replace(
                    "--- UPG_LIST_POST ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====",
                    "--- UPG_LIST_POST ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====",
                ),
                True,
                shots,
            )["Software Center polkit prompts verified"]
        )
        # Cached state fails closed if an unexpected UPG_LIST_POST transcript is present, and any error state fails closed.
        self.assertFalse(
            proof.evaluate_upgraded_040_evidence(
                post_ev.replace(
                    transcript,
                    transcript
                    + "--- UPG_LIST_POST ---\n"
                    + "==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\n"
                    + "Password: \n",
                ),
                True,
                shots,
            )["Software Center polkit prompts verified"]
        )
        for bad_state in ("not_run", "wrong_action", "prompt_lost", "pw_file_error", "prompt_timeout", "auth_ended", "unexpected_second_prompt"):
            self.assertFalse(
                proof.evaluate_upgraded_040_evidence(
                    post_ev.replace('"list_post_prompt_state": "not_needed_cached"', f'"list_post_prompt_state": "{bad_state}"'),
                    True,
                    shots,
                )["Software Center polkit prompts verified"],
                bad_state,
            )
        shot_keys = {
            "polkit_list": "screenshot list prompt",
            "updates_before": "screenshot updates before",
            "polkit_plan": "screenshot plan prompt",
            "polkit_apply": "screenshot updates during",
            "updates_after": "screenshot updates after",
            "review": "screenshot review",
            "confirm": "screenshot confirm",
            "result": "screenshot result",
        }
        self.assertEqual(set(shot_keys), set(proof.U040_SC_STAGE_PNGS))
        for stage, key in shot_keys.items():
            missing_shot = dict(shots)
            missing_shot[stage] = False
            failed = proof.evaluate_upgraded_040_evidence(post_ev, True, missing_shot)
            self.assertFalse(failed[key])
            self.assertFalse(all(failed.values()))
        self.assertFalse(proof.evaluate_upgraded_040_evidence(post_ev, True, shots, cleanup_ok=False)["proof secrets cleaned up"])

    def test_evaluate_stock_units_evidence_pass_and_fail_closed(self):
        boot_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        boot_hex = boot_id.replace("-", "")
        dropin = "# /usr/lib/systemd/system/dnf5-automatic.service.d/50-avalonos.conf\n[Service]\nExecStart=\nExecStart=/usr/libexec/avalonos/autoupdate-run --stock-unit\n"
        banner = "==== AUTHENTICATING FOR org.avalonos.softwarecenter.autoupdate ====\nPassword: \n"
        set_ok = lambda m: json.dumps({"type": "result", "ok": True, "code": "ok", "detail": {"mode": m}})
        st_off = json.dumps({"verb": "autoupdate", "mode": "off", "result": "refused", "reason": "stock-unit", "reboot_pending": False, "time": 1700000001})
        st_sec = json.dumps({"verb": "autoupdate", "mode": "security", "result": "ok", "reboot_pending": False, "time": 1700000002})
        st_all = json.dumps({"verb": "autoupdate", "mode": "all", "result": "ok", "reboot_pending": False, "time": 1700000003})
        ev = "\n".join([
            "=== SECTION: boot_id_before ===", boot_id,
            "=== SECTION: list_boots_before ===", f" 0 {boot_hex} Sun 2026-12-13",
            "=== SECTION: cat_dnf5 ===", dropin + "cat_dnf5_rc=0",
            "=== SECTION: cat_dnf ===", dropin + "cat_dnf_rc=0",
            "=== SECTION: pkexec_prompt ===",
            "set_off_prompt_state=prompt_seen\nset_sec_prompt_state=prompt_seen\nset_all_prompt_state=prompt_seen",
            "=== SECTION: prompt_transcript ===",
            f"--- SU_SET_OFF ---\n{banner}--- SU_SET_SEC ---\n{banner}--- SU_SET_ALL ---\n{banner}",
            "=== SECTION: set_off_rc ===", "set_rc=0",
            "=== SECTION: set_off_json ===", set_ok("off"),
            "=== SECTION: off_rc ===", "off_dnf5_rc=1\noff_dnf_rc=1",
            "=== SECTION: off_tx ===", "tx_before_off=5\ntx_after_off=5",
            "=== SECTION: tx_query_rc ===", "before_rc=0\nafter_rc=0",
            "=== SECTION: tx_before_stderr ===", "",
            "=== SECTION: tx_after_stderr ===", "",
            "=== SECTION: tx_before_snapshot ===",
            "ID Command line Date and time Action(s) Altered\n5 upgrade 2026-12-13 01:02:03 Upgrade 1",
            "=== SECTION: tx_after_snapshot ===",
            "ID Command line Date and time Action(s) Altered\n5 upgrade 2026-12-13 01:02:03 Upgrade 1",
            "=== SECTION: off_hist_count ===", "hist_before_off=10\nhist_after_off=12",
            "=== SECTION: off_hist_tail ===",
            json.dumps({"verb": "autoupdate", "mode": "off", "result": "refused", "reason": "stock-unit", "reboot_pending": False}),
            json.dumps({"verb": "autoupdate", "mode": "off", "result": "refused", "reason": "stock-unit", "reboot_pending": False}),
            "=== SECTION: off_dnf5_journal ===", "AVALONOS_AUTOUPDATE result=refused reason=stock-unit mode=off reboot_pending=false",
            "=== SECTION: off_dnf5_status ===", st_off,
            "=== SECTION: off_dnf_journal ===", "AVALONOS_AUTOUPDATE result=refused reason=stock-unit mode=off reboot_pending=false",
            "=== SECTION: off_dnf_status ===", st_off,
            "=== SECTION: set_sec_rc ===", "set_rc=0",
            "=== SECTION: set_sec_json ===", set_ok("security"),
            "=== SECTION: sec_rc ===", "sec_unit_rc=0",
            "=== SECTION: sec_journal ===", "AVALONOS_AUTOUPDATE result=ok mode=security reboot_pending=false",
            "=== SECTION: sec_status ===", st_sec,
            "=== SECTION: sec_hist_count ===", "hist_before_sec=13\nhist_after_sec=14",
            "=== SECTION: sec_hist_tail ===", json.dumps({"verb": "autoupdate", "mode": "security", "result": "ok", "reboot_pending": False}),
            "=== SECTION: secdnf_rc ===", "secdnf_unit_rc=0",
            "=== SECTION: secdnf_journal ===", "AVALONOS_AUTOUPDATE result=ok mode=security reboot_pending=false",
            "=== SECTION: secdnf_status ===", st_sec,
            "=== SECTION: secdnf_hist_count ===", "hist_before_secdnf=14\nhist_after_secdnf=15",
            "=== SECTION: secdnf_hist_tail ===", json.dumps({"verb": "autoupdate", "mode": "security", "result": "ok", "reboot_pending": False}),
            "=== SECTION: set_all_rc ===", "set_rc=0",
            "=== SECTION: set_all_json ===", set_ok("all"),
            "=== SECTION: all_rc ===", "all_unit_rc=0",
            "=== SECTION: all_journal ===", "AVALONOS_AUTOUPDATE result=ok mode=all reboot_pending=false",
            "=== SECTION: all_status ===", st_all,
            "=== SECTION: all_hist_count ===", "hist_before_all=15\nhist_after_all=16",
            "=== SECTION: all_hist_tail ===", json.dumps({"verb": "autoupdate", "mode": "all", "result": "ok", "reboot_pending": False}),
            "=== SECTION: alldnf5_rc ===", "alldnf5_unit_rc=0",
            "=== SECTION: alldnf5_journal ===", "AVALONOS_AUTOUPDATE result=ok mode=all reboot_pending=false",
            "=== SECTION: alldnf5_status ===", st_all,
            "=== SECTION: alldnf5_hist_count ===", "hist_before_alldnf5=16\nhist_after_alldnf5=17",
            "=== SECTION: alldnf5_hist_tail ===", json.dumps({"verb": "autoupdate", "mode": "all", "result": "ok", "reboot_pending": False}),
            "=== SECTION: boot_baseline ===", "baseline_rc=0",
            "=== SECTION: boot_id_after ===", boot_id,
            "=== SECTION: list_boots_after ===", f" 0 {boot_hex} Sun 2026-12-13",
        ])
        shots = {"off": True, "security": True, "all": True}
        checks = proof.evaluate_stock_units_evidence(ev, True, shots, True, cleanup_ok=True)
        self.assertTrue(all(checks.values()), checks)

        # Fail closed when off mode allows rc=0 or increments dnf tx or drops reason=stock-unit.
        self.assertFalse(proof.evaluate_stock_units_evidence(ev.replace("off_dnf5_rc=1", "off_dnf5_rc=0"), True, shots, True)["mode off dnf5-automatic refused in journal"])
        self.assertFalse(proof.evaluate_stock_units_evidence(ev.replace("tx_after_off=5", "tx_after_off=6"), True, shots, True)["mode off no dnf transaction"])
        self.assertFalse(proof.evaluate_stock_units_evidence(ev.replace("reason=stock-unit ", ""), True, shots, True)["mode off dnf5-automatic refused in journal"])
        self.assertFalse(proof.evaluate_stock_units_evidence(ev.replace("before_rc=0", "before_rc=1"), True, shots, True)["mode off no dnf transaction"])
        stderr_ev = ev.replace(
            "=== SECTION: tx_before_stderr ===",
            "=== SECTION: tx_before_stderr ===\nerror: history unavailable",
        )
        if "=== SECTION: tx_before_stderr ===" not in ev:
            stderr_ev = ev.replace(
                "=== SECTION: tx_query_rc ===",
                "=== SECTION: tx_before_stderr ===\nerror: history unavailable\n=== SECTION: tx_query_rc ===",
            )
        self.assertFalse(proof.evaluate_stock_units_evidence(stderr_ev, True, shots, True)["mode off no dnf transaction"])
        unequal = ev.replace(
            "=== SECTION: tx_after_snapshot ===",
            "=== SECTION: tx_before_snapshot ===\nID Command line Date and time Action(s) Altered\n"
            "1 dnf upgrade 2026-12-12 21:01:29 U 2\n"
            "=== SECTION: tx_after_snapshot ===\n"
            "ID Command line Date and time Action(s) Altered\n"
            "2 dnf upgrade 2026-12-12 21:01:29 U 2",
        )
        self.assertFalse(proof.evaluate_stock_units_evidence(unequal, True, shots, True)["mode off no dnf transaction"])

    def test_evaluate_avalonos_repo_evidence_pass_and_fail_closed(self):
        boot_id = "12345678-1234-5678-1234-567812345678"
        boot_hex = boot_id.replace("-", "")
        repo_conf = (
            "[avalonos]\n"
            "enabled=1\n"
            "gpgcheck=1\n"
            "repo_gpgcheck=1\n"
            "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-test\n"
            "sslverify=1\n"
        )
        banner = "==== AUTHENTICATING FOR org.avalonos.softwarecenter.autoupdate ====\nPassword: \n"
        ev = "\n".join([
            "=== SECTION: boot_id_before ===", boot_id,
            "=== SECTION: boot_id_mid ===", boot_id,
            "=== SECTION: list_boots_before ===", f" 0 {boot_hex} Sun 2026-12-13",
            "=== SECTION: avalonos_repo ===", repo_conf,
            "=== SECTION: target_pkg ===",
            "target_pkg=avalonos-docs\ninstalled_before=1:0.4.5-1.fc44\navailable_evr=1:0.4.5-2.fc44",
            "=== SECTION: pkexec_prompt ===", "ar_set_all_prompt_state=prompt_seen",
            "=== SECTION: prompt_transcript ===", f"--- AR_SET_ALL ---\n{banner}",
            "=== SECTION: set_all_rc ===", "set_rc=0",
            "=== SECTION: set_all_json ===", json.dumps({"type": "result", "ok": True, "code": "ok", "detail": {"mode": "all"}}),
            "=== SECTION: ok_service ===", "ok_service_rc=0",
            "=== SECTION: installed_after ===", "installed_after=1:0.4.5-2.fc44",
            "=== SECTION: journal_ok ===", "Dec 13 avalonos-autoupdate: AVALONOS_AUTOUPDATE_OK mode=all reboot_pending=false",
            "=== SECTION: status_ok ===", json.dumps({"verb": "autoupdate", "mode": "all", "result": "ok", "reboot_pending": False, "time": 1700000100}),
            "=== SECTION: history_ok_count ===", "hist_before_ok=2\nhist_after_ok=3",
            "=== SECTION: history_ok_tail ===", json.dumps({"verb": "autoupdate", "mode": "all", "result": "ok", "reboot_pending": False}),
            "=== SECTION: boot_baseline ===", "baseline_rc=0",
            "=== SECTION: clean_ok ===", "clean_rc=0",
            "=== SECTION: effective_repo ===",
            "repoinfo_rc=0\n"
            "baseurl=https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/\n"
            "metalink=\n"
            "effective_url=https://avalonwavesoftware.github.io/AvalonOS/repo/44/x86_64/\n"
            "hosts_line=10.0.2.100 avalonwavesoftware.github.io",
            "=== SECTION: clean_unreach ===", "clean_rc=0",
            "=== SECTION: probe_unreach ===", "probe_rc=1",
            "=== SECTION: unreach_service ===", "unreach_service_rc=1",
            "=== SECTION: journal_unreach ===", "Dec 13 avalonos-autoupdate: AVALONOS_AUTOUPDATE_FAIL mode=all repo=avalonos reason=unreachable",
            "=== SECTION: status_unreach ===", json.dumps({"verb": "autoupdate", "mode": "all", "result": "failed", "reboot_pending": False, "time": 1700000110}),
            "=== SECTION: history_unreach_count ===", "hist_before_unreach=3\nhist_after_unreach=4",
            "=== SECTION: history_unreach_tail ===", json.dumps({"verb": "autoupdate", "mode": "all", "result": "failed", "reboot_pending": False}),
            "=== SECTION: boot_id_after ===", boot_id,
            "=== SECTION: list_boots_after ===", f" 0 {boot_hex} Sun 2026-12-13",
        ])
        checks = proof.evaluate_avalonos_repo_evidence(ev, True, True, True, cleanup_ok=True)
        self.assertTrue(all(checks.values()), checks)

        # Fail closed when version didn't bump, AVALONOS_AUTOUPDATE_OK missing, or FAIL doesn't name avalonos.
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("installed_after=1:0.4.5-2.fc44", "installed_after=1:0.4.5-1.fc44"), True, True, True)["bumped package upgraded to expected version"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("AVALONOS_AUTOUPDATE_OK", "AVALONOS_AUTOUPDATE result=failed"), True, True, True)["journal records AVALONOS_AUTOUPDATE_OK"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("repo=avalonos reason=unreachable", "reason=network_error"), True, True, True)["journal records AVALONOS_AUTOUPDATE_FAIL for avalonos (step=update)"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("unreach_service_rc=1", "unreach_service_rc=0"), True, True, True)["unreachable run service failed nonzero"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("effective_url=https://avalonwavesoftware.github.io/AvalonOS/repo/44/x86_64/", "effective_url=https://example.invalid/repo/"), True, True, True)["effective avalonos url is controlled repo"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("hosts_line=10.0.2.100 avalonwavesoftware.github.io", "hosts_line=10.0.2.100 example.invalid"), True, True, True)["effective avalonos url is controlled repo"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("clean_rc=0", "clean_rc=1", 1), True, True, True)["avalonos metadata clean rc 0"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("probe_rc=1", "probe_rc=0"), True, True, True)["unreachable avalonos probe failed"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("probe_rc=1", "probe_rc=99"), True, True, True)["unreachable avalonos probe failed"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("repo=avalonos reason=unreachable", "repo=fedora reason=unreachable"), True, True, True)["journal records AVALONOS_AUTOUPDATE_FAIL for avalonos (step=update)"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("probe_rc=1", "probe_rc=0"), True, True, True)["unreachable avalonos probe failed"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("probe_rc=1", "probe_rc=99"), True, True, True)["unreachable avalonos probe failed"]
        )
        self.assertFalse(
            proof.evaluate_avalonos_repo_evidence(ev.replace("clean_rc=0", "clean_rc=1", 1), True, True, True)["avalonos metadata clean rc 0"]
        )

    def test_sc_ui_pty_driver_end_to_end_with_fake_tui(self):
        secret = "FakeUiPw!42"
        fake_tui_src = (
            "#!/usr/bin/env python3\n"
            "import sys, termios, tty\n"
            "fd = sys.stdin.fileno()\n"
            "old = termios.tcgetattr(fd)\n"
            "def draw(lines):\n"
            "    sys.stdout.write('\\x1b[?1049h\\x1b[2J')\n"
            "    for i, ln in enumerate(lines, 1):\n"
            "        sys.stdout.write('\\x1b[%d;1H%s' % (i, ln))\n"
            "    sys.stdout.flush()\n"
            "def ask_polkit(action, leave_alt=True):\n"
            "    termios.tcsetattr(fd, termios.TCSADRAIN, old)\n"
            "    prefix = '\\x1b[?1049l' if leave_alt else ''\n"
            "    sys.stdout.write('%s==== AUTHENTICATING FOR %s ====\\r\\nPassword: ' % (prefix, action))\n"
            "    sys.stdout.flush()\n"
            "    pw = sys.stdin.readline().rstrip('\\r\\n')\n"
            "    tty.setraw(fd)\n"
            "    return pw\n"
            "try:\n"
            "    tty.setraw(fd)\n"
            "    args = set(sys.argv[1:])\n"
            "    if '--alt-screen-list-prompt' in args:\n"
            "        draw(['AvalonOS Software Center', '\\u250c\\u2500 Checking... \\u2500\\u2510', 'Progress: \\u2026'])\n"
            "        pw0 = ask_polkit('org.avalonos.softwarecenter.update-list', leave_alt=False)\n"
            "    else:\n"
            "        draw(['AvalonOS Software Center', 'Checking...'])\n"
            "        list_act = 'org.avalonos.softwarecenter.update-all' if '--wrong-list-action' in args else 'org.avalonos.softwarecenter.update-list'\n"
            "        pw0 = ask_polkit(list_act, leave_alt=True)\n"
            "    if pw0 != __SECRET__: sys.exit(9)\n"
            "    draw(['AvalonOS Software Center', '[System]  Flatpak', '2 updates, 1 security, 0 selected', 'Progress: 0%', 'Updates loaded.'])\n"
            "    ch = sys.stdin.read(1)\n"
            "    if ch != 'U': sys.exit(10)\n"
            "    bad = '--wrong-action' in args\n"
            "    pw1 = ask_polkit('org.example.wrong' if bad else 'org.avalonos.softwarecenter.update-all')\n"
            "    if pw1 != __SECRET__: sys.exit(11)\n"
            "    draw(['Review update all', 'Update: 2 RPM packages, 0 Flatpaks', '>[Cancel]   [Update all]'])\n"
            "    if sys.stdin.read(1) != '\\t': sys.exit(12)\n"
            "    draw(['Review update all', 'Update: 2 RPM packages, 0 Flatpaks', ' [Cancel]  >[Update all]'])\n"
            "    if sys.stdin.read(1) not in ('\\r', '\\n'): sys.exit(13)\n"
            "    pw2 = ask_polkit('org.avalonos.softwarecenter.update-all')\n"
            "    if pw2 != __SECRET__: sys.exit(14)\n"
            "    draw(['Result', 'Update complete', 'RPM: updated 2, failed 0', 'Flatpak: updated 0, failed 0'])\n"
            "    if sys.stdin.read(1) not in ('\\r', '\\n'): sys.exit(15)\n"
            "    if '--post-list-on-close' in args:\n"
            "        pw3 = ask_polkit('org.avalonos.softwarecenter.update-list', leave_alt=('--post-list-alt' not in args))\n"
            "        if pw3 != __SECRET__: sys.exit(18)\n"
            "        sys.stdout.write('\\r\\n==== AUTHENTICATION COMPLETE ====\\r\\n')\n"
            "        sys.stdout.flush()\n"
            "        draw(['AvalonOS Software Center', '[System]  Flatpak', '0 updates, 0 security, 0 selected', 'Progress: 0%', 'Updates loaded.'])\n"
            "    else:\n"
            "        draw(['AvalonOS Software Center', '[System]  Flatpak', '2 updates, 1 security, 0 selected', 'Updates loaded.'])\n"
            "        if sys.stdin.read(1) != 'r': sys.exit(16)\n"
            "        if '--post-list-prompt' in args or '--wrong-post-list-action' in args or '--smuggled-post-list' in args:\n"
            "            if '--smuggled-post-list' in args:\n"
            "                termios.tcsetattr(fd, termios.TCSADRAIN, old)\n"
            "                sys.stdout.write(\n"
            "                    '==== AUTHENTICATING FOR org.evil.post ====\\r\\n'\n"
            "                    '\\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\\r\\n'\n"
            "                    'Password: '\n"
            "                )\n"
            "                sys.stdout.flush()\n"
            "                pw3 = sys.stdin.readline().rstrip('\\r\\n')\n"
            "                tty.setraw(fd)\n"
            "            else:\n"
            "                post_act = 'org.avalonos.softwarecenter.update-all' if '--wrong-post-list-action' in args else 'org.avalonos.softwarecenter.update-list'\n"
            "                pw3 = ask_polkit(post_act, leave_alt=('--post-list-alt' not in args))\n"
            "            if pw3 != __SECRET__: sys.exit(19)\n"
            "            sys.stdout.write('\\r\\n==== AUTHENTICATION COMPLETE ====\\r\\n')\n"
            "            sys.stdout.flush()\n"
            "        draw(['AvalonOS Software Center', '[System]  Flatpak', '0 updates, 0 security, 0 selected', 'Progress: 0%', 'Updates loaded.'])\n"
            "    if sys.stdin.read(1) != 'q': sys.exit(17)\n"
            "finally:\n"
            "    termios.tcsetattr(fd, termios.TCSADRAIN, old)\n"
            "    sys.stdout.write('\\x1b[?1049l')\n"
            "    sys.stdout.flush()\n"
        ).replace("__SECRET__", repr(secret))

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            driver = tdir / "sc-ui-pty-driver.py"
            driver.write_text(proof.build_guest_sc_ui_pty_driver(), encoding="ascii")
            fake_tui = tdir / "fake-sc.py"
            fake_tui.write_text(fake_tui_src, encoding="ascii")
            os.chmod(fake_tui, 0o755)

            list_pw = tdir / "UPG_LIST.pw"
            list_post_pw = tdir / "UPG_LIST_POST.pw"
            plan_pw = tdir / "UPG_PLAN.pw"
            apply_pw = tdir / "UPG_APPLY.pw"
            all_pws = (list_pw, list_post_pw, plan_pw, apply_pw)

            res_file = tdir / "res.json"
            scr_file = tdir / "screens.txt"
            tr_file = tdir / "transcript.txt"
            stage_file = tdir / "stage"

            def run_driver(extra_tui_args=(), list_pw_mode=0o600, list_post_pw_mode=0o600):
                for p in all_pws:
                    p.write_text(secret + "\n", encoding="utf-8")
                    if p == list_pw:
                        os.chmod(p, list_pw_mode)
                    elif p == list_post_pw:
                        os.chmod(p, list_post_pw_mode)
                    else:
                        os.chmod(p, 0o600)
                return subprocess.run(
                    [
                        "/usr/bin/python3", str(driver),
                        "--action-id", proof.UPDATEALL_POLKIT_ACTION,
                        "--list-action-id", proof.UPDATELIST_POLKIT_ACTION,
                        "--list-pw-file", str(list_pw),
                        "--list-post-pw-file", str(list_post_pw),
                        "--plan-pw-file", str(plan_pw),
                        "--apply-pw-file", str(apply_pw),
                        "--stage-file", str(stage_file),
                        "--result-file", str(res_file),
                        "--screens-file", str(scr_file),
                        "--transcript-file", str(tr_file),
                        "--load-timeout", "10",
                        "--prompt-timeout", "10",
                        "--apply-timeout", "10",
                        "--", "/usr/bin/python3", str(fake_tui), *extra_tui_args,
                    ],
                    capture_output=True, text=True, timeout=30,
                )

            # Happy path (cached post-update list): standard LeaveAlternateScreen and in-alt-screen worker prompt.
            for extra in ((), ("--alt-screen-list-prompt",)):
                proc = run_driver(extra)
                self.assertEqual(proc.returncode, 0, f"{extra}: {proc.stderr}\n{res_file.read_text(encoding='utf-8')}")
                for p in all_pws:
                    self.assertFalse(p.exists(), f"{extra}: {p} leaked")
                res_obj = json.loads(res_file.read_text(encoding="utf-8"))
                self.assertEqual(res_obj["status"], "ok")
                self.assertEqual(res_obj["list_prompt_state"], "prompt_seen")
                self.assertEqual(res_obj["plan_prompt_state"], "prompt_seen")
                self.assertEqual(res_obj["apply_prompt_state"], "prompt_seen")
                self.assertEqual(res_obj["list_post_prompt_state"], "not_needed_cached")
                self.assertEqual(res_obj["ui_count_before"], 2)
                self.assertEqual(res_obj["ui_count_after"], 0)
                self.assertTrue(res_obj["result_complete"])
                self.assertEqual(res_obj["rpm_updated"], 2)
                self.assertEqual(res_obj["rpm_failed"], 0)
                self.assertEqual(res_obj["app_exit_rc"], 0)
                self.assertEqual(
                    res_obj["stages_completed"],
                    [
                        "polkit_list", "updates_before", "polkit_plan", "review",
                        "confirm", "polkit_apply", "result", "updates_after",
                    ],
                )
                for txt in (proc.stdout, proc.stderr, res_file.read_text(), scr_file.read_text(), tr_file.read_text()):
                    self.assertNotIn(secret, txt)
                parsed_tr = proof.parse_labeled_transcripts(
                    tr_file.read_text(), ("UPG_LIST", "UPG_PLAN", "UPG_APPLY", "UPG_LIST_POST"),
                )
                self.assertTrue(proof.validate_prompt_transcript(parsed_tr.get("UPG_LIST", ""), proof.UPDATELIST_POLKIT_ACTION))
                self.assertTrue(proof.validate_prompt_transcript(parsed_tr.get("UPG_PLAN", ""), proof.UPDATEALL_POLKIT_ACTION))
                self.assertTrue(proof.validate_prompt_transcript(parsed_tr.get("UPG_APPLY", ""), proof.UPDATEALL_POLKIT_ACTION))
                self.assertNotIn("UPG_LIST_POST", parsed_tr)

            # Happy path (uncached/expired post-update list): on 'r' refresh (leave_alt and in-alt) and on Result close.
            for extra in (
                ("--post-list-prompt",),
                ("--post-list-prompt", "--post-list-alt"),
                ("--post-list-on-close",),
                ("--post-list-on-close", "--post-list-alt"),
            ):
                proc = run_driver(extra)
                self.assertEqual(proc.returncode, 0, f"{extra}: {proc.stderr}\n{res_file.read_text(encoding='utf-8')}")
                for p in all_pws:
                    self.assertFalse(p.exists(), f"{extra}: {p} leaked")
                res_obj = json.loads(res_file.read_text(encoding="utf-8"))
                self.assertEqual(res_obj["status"], "ok")
                self.assertEqual(res_obj["list_prompt_state"], "prompt_seen")
                self.assertEqual(res_obj["plan_prompt_state"], "prompt_seen")
                self.assertEqual(res_obj["apply_prompt_state"], "prompt_seen")
                self.assertEqual(res_obj["list_post_prompt_state"], "prompt_seen")
                self.assertEqual(res_obj["ui_count_before"], 2)
                self.assertEqual(res_obj["ui_count_after"], 0)
                self.assertEqual(
                    res_obj["stages_completed"],
                    [
                        "polkit_list", "updates_before", "polkit_plan", "review",
                        "confirm", "polkit_apply", "result", "polkit_list_post", "updates_after",
                    ],
                )
                for txt in (proc.stdout, proc.stderr, res_file.read_text(), scr_file.read_text(), tr_file.read_text()):
                    self.assertNotIn(secret, txt)
                parsed_tr = proof.parse_labeled_transcripts(
                    tr_file.read_text(), ("UPG_LIST", "UPG_PLAN", "UPG_APPLY", "UPG_LIST_POST"),
                )
                self.assertTrue(proof.validate_prompt_transcript(parsed_tr.get("UPG_LIST_POST", ""), proof.UPDATELIST_POLKIT_ACTION))

            # Wrong polkit action and smuggled foreign banner on post-update list prompt must fail closed
            # without typing password and clean up all 4 pw files.
            for bad_post_flag in (("--wrong-post-list-action",), ("--smuggled-post-list",)):
                proc_bad_post = run_driver(bad_post_flag)
                self.assertNotEqual(proc_bad_post.returncode, 0, bad_post_flag)
                for p in all_pws:
                    self.assertFalse(p.exists(), f"{bad_post_flag}: {p} leaked")
                bad_post_obj = json.loads(res_file.read_text(encoding="utf-8"))
                self.assertEqual(bad_post_obj["status"], "fail", bad_post_flag)
                self.assertEqual(bad_post_obj["list_post_prompt_state"], "wrong_action", bad_post_flag)
                for txt in (proc_bad_post.stdout, proc_bad_post.stderr, res_file.read_text(), scr_file.read_text(), tr_file.read_text()):
                    self.assertNotIn(secret, txt)

            # Bad mode on UPG_LIST_POST.pw on uncached path must fail closed and clean up all 4 pw files.
            proc_bad_post_mode = run_driver(("--post-list-prompt",), list_post_pw_mode=0o644)
            self.assertNotEqual(proc_bad_post_mode.returncode, 0)
            for p in all_pws:
                self.assertFalse(p.exists())
            bad_post_mode_obj = json.loads(res_file.read_text(encoding="utf-8"))
            self.assertEqual(bad_post_mode_obj["status"], "fail")
            self.assertEqual(bad_post_mode_obj["list_post_prompt_state"], "pw_file_error")

            # Wrong polkit action on Stage 1 (update-list) must fail closed without typing any password,
            # and must clean up all four password files.
            proc_bad_list = run_driver(("--wrong-list-action",))
            self.assertNotEqual(proc_bad_list.returncode, 0)
            for p in all_pws:
                self.assertFalse(p.exists())
            bad_list_obj = json.loads(res_file.read_text(encoding="utf-8"))
            self.assertEqual(bad_list_obj["status"], "fail")
            self.assertEqual(bad_list_obj["list_prompt_state"], "wrong_action")
            self.assertEqual(bad_list_obj["plan_prompt_state"], "not_run")
            self.assertEqual(bad_list_obj["apply_prompt_state"], "not_run")
            self.assertEqual(bad_list_obj["list_post_prompt_state"], "not_run")
            for txt in (proc_bad_list.stdout, proc_bad_list.stderr, res_file.read_text(), scr_file.read_text(), tr_file.read_text()):
                self.assertNotIn(secret, txt)

            # Wrong polkit action on Stage 2 (update-all plan) must fail closed without typing password.
            proc_bad = run_driver(("--wrong-action",))
            self.assertNotEqual(proc_bad.returncode, 0)
            for p in all_pws:
                self.assertFalse(p.exists())
            bad_obj = json.loads(res_file.read_text(encoding="utf-8"))
            self.assertEqual(bad_obj["status"], "fail")
            self.assertEqual(bad_obj["list_prompt_state"], "prompt_seen")
            self.assertEqual(bad_obj["plan_prompt_state"], "wrong_action")
            self.assertEqual(bad_obj["apply_prompt_state"], "not_run")
            self.assertEqual(bad_obj["list_post_prompt_state"], "not_run")

            # Bad mode on UPG_LIST.pw must fail closed without typing password and still clean up all pw files.
            proc_bad_mode = run_driver(list_pw_mode=0o644)
            self.assertNotEqual(proc_bad_mode.returncode, 0)
            for p in all_pws:
                self.assertFalse(p.exists())
            bad_mode_obj = json.loads(res_file.read_text(encoding="utf-8"))
            self.assertEqual(bad_mode_obj["status"], "fail")
            self.assertEqual(bad_mode_obj["list_prompt_state"], "pw_file_error")

            # Missing --list-pw-file / --list-post-pw-file / --list-action-id fails argument validation with rc=2.
            for missing_flag in ("--list-pw-file", "--list-post-pw-file", "--list-action-id"):
                cmd = [
                    "/usr/bin/python3", str(driver),
                    "--action-id", proof.UPDATEALL_POLKIT_ACTION,
                    "--list-action-id", proof.UPDATELIST_POLKIT_ACTION,
                    "--list-pw-file", str(list_pw),
                    "--list-post-pw-file", str(list_post_pw),
                    "--plan-pw-file", str(plan_pw),
                    "--apply-pw-file", str(apply_pw),
                    "--stage-file", str(stage_file),
                    "--result-file", str(res_file),
                    "--screens-file", str(scr_file),
                    "--transcript-file", str(tr_file),
                    "--", "/usr/bin/python3", str(fake_tui),
                ]
                idx = cmd.index(missing_flag)
                del cmd[idx:idx + 2]
                proc_missing = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                self.assertEqual(proc_missing.returncode, 2, missing_flag)

    def test_main_wires_all_optional_flags_and_writes_result_json(self):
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

            def fake_simple(step_name):
                def _fn(*args, **kwargs):
                    call_order.append(step_name)
                    return {"status": "PASS", "checks": {"ok": True}}
                return _fn

            def fake_prep(*args, **kwargs):
                call_order.append("prep_" + args[5])
                return {"status": "PASS", "checks": {"ok": True}}

            def fake_mode(*args, **kwargs):
                call_order.append("mode_" + args[5])
                return {"status": "PASS", "checks": {"ok": True}}

            with mock.patch.object(proof, "check_host_prereqs", return_value=("/c", "/v")), \
                 mock.patch.object(proof, "prepare_run_credentials", return_value=("pw", os.path.join(tmp, "run-seed.img"))), \
                 mock.patch.object(proof, "make_tls_server", return_value=fake_srv), \
                 mock.patch.object(proof, "step_install", side_effect=fake_install), \
                 mock.patch.object(proof, "step_boot_and_check", side_effect=fake_boot), \
                 mock.patch.object(proof, "step_update_all", side_effect=fake_simple("update_all")), \
                 mock.patch.object(proof, "step_autoupdate_avalonos_repo", side_effect=fake_simple("autoupdate_avalonos_repo")), \
                 mock.patch.object(proof, "step_prep_downgrade", side_effect=fake_prep), \
                 mock.patch.object(proof, "step_autoupdate_mode", side_effect=fake_mode), \
                 mock.patch.object(proof, "step_stock_units", side_effect=fake_simple("stock_units")), \
                 mock.patch.object(proof, "step_upgraded_040", side_effect=fake_simple("upgraded_040")), \
                 mock.patch.object(proof, "cleanup_qcow2_disks", return_value=[]), \
                 mock.patch.object(proof, "write_sha256sums"):
                rc = proof.main([
                    "--kit", tmp, "--repo-dir", tmp, "--out", out,
                    "--upgraded-040", "--stock-units", "--autoupdate-avalonos-repo",
                ])

            self.assertEqual(rc, 0)
            expected = (
                "fresh_install",
                "fresh_boot",
                "update_all",
                "autoupdate_avalonos_repo",
                "prep_security",
                "mode_security",
                "post_reboot_security",
                "prep_all",
                "mode_all",
                "post_reboot_all",
                "stock_units",
                "upgraded_040",
            )
            self.assertEqual(tuple(call_order), expected)
            result_doc = json.loads(Path(out, "RESULT.json").read_text(encoding="utf-8"))
            self.assertEqual(result_doc["overall"], "PASS")
            self.assertEqual(tuple(result_doc["steps"].keys()), expected + ("password_scan",))
            self.assertEqual(result_doc["steps"]["password_scan"]["status"], "PASS")


class HarnessHardeningTests(unittest.TestCase):
    def test_sha512_crypt_matches_published_glibc_vector(self):
        expected = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        self.assertEqual(proof.sha512_crypt("Hello world!", "saltstring"), expected)
        if os.path.isfile("/usr/bin/openssl"):
            proc = subprocess.run(
                ["/usr/bin/openssl", "passwd", "-6", "-salt", "saltstring", "-stdin"],
                input="Hello world!\n",
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), expected)

    def test_generate_run_password_uses_token_urlsafe_24(self):
        with mock.patch.object(proof.secrets, "token_urlsafe", return_value="A" * 32) as drawn:
            password = proof.generate_run_password()
        drawn.assert_called_with(24)
        self.assertEqual(password, "A" * 32)
        src = inspect.getsource(proof.firstboot_tui)
        self.assertIn("type_text(pw, secret=True)", src)

    def test_prepare_run_credentials_stores_hash_not_plaintext(self):
        if not (os.path.isfile("/usr/sbin/mke2fs") and os.path.isfile("/usr/sbin/debugfs")):
            self.skipTest("mke2fs or debugfs is missing")
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(proof.secrets, "token_urlsafe", return_value="SeedCheckTokenAa1"):
                password, seed_path = proof.prepare_run_credentials(tmp, user="qa")
            try:
                self.assertEqual(password, "SeedCheckTokenAa1")
                self.assertEqual(os.stat(seed_path).st_mode & 0o777, 0o600)
                self.assertFalse(proof.file_contains_password(seed_path, password))
                proc = proof.run_cmd(
                    ["/usr/sbin/debugfs", "-R", "cat %s" % proof.SEED_CONF_NAME, seed_path],
                    capture_output=True,
                    text=True,
                    timeout=proof.DEBUGFS_READ_TIMEOUT,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("user=qa\n", proc.stdout)
                self.assertIn("hash=$6$", proc.stdout)
                self.assertNotIn(password, proc.stdout)
                self.assertNotIn(password, proc.stderr)
            finally:
                proof.retire_proof_image(seed_path)

    def test_vm_attaches_per_run_seed_and_fails_closed_without_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = os.path.join(tmp, "CODE.fd")
            vars_ = os.path.join(tmp, "VARS.fd")
            disk = os.path.join(tmp, "disk.qcow2")
            proof_img = os.path.join(tmp, "proof.img")
            seed = os.path.join(tmp, "run-seed.img")
            for path, blob in ((code, b"c"), (vars_, b"v"), (seed, b"seed")):
                with open(path, "wb") as fh:
                    fh.write(blob)
            with self.assertRaises(ValueError):
                proof.VM("vm", (code, vars_), disk, tmp, "boot", [], proof_img, tmp, 1024)
            link = os.path.join(tmp, "seed-link.img")
            os.symlink(seed, link)
            with self.assertRaises(ValueError):
                proof.VM("vm", (code, vars_), disk, tmp, "boot", [], proof_img, tmp, 1024, seed_image=link)
            vm = proof.VM("vm", (code, vars_), disk, tmp, "boot", [], proof_img, tmp, 1024, seed_image=seed)
            joined = " ".join(vm.args)
            self.assertIn("file=%s,format=raw,if=none,id=seed,readonly=on" % seed, joined)
            self.assertNotIn("seed/seed.img", joined)
            self.assertNotIn("pw.txt", joined)

    def test_password_scan_encodings_chunks_symlinks_and_cli(self):
        password = "ScanToken-Aa1"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            utf8 = root / "utf8.txt"
            utf8.write_bytes(b"prefix-" + password.encode("utf-8") + b"-suffix")
            self.assertIn("utf8.txt", proof.scan_run_artifacts(tmp, password))
            utf8.unlink()

            for encoding, name in (("utf-16-le", "le.bin"), ("utf-16-be", "be.bin")):
                path = root / name
                path.write_bytes(b"\x00\x01" + password.encode(encoding))
                self.assertTrue(proof.file_contains_password(str(path), password))
                path.unlink()

            raw = password.encode("utf-8")
            for align in (0, 1, 2):
                start = (3 - align) % 3
                end = start + 3 * ((len(raw) - start) // 3)
                piece = raw[start:end]
                import base64
                path = root / ("b64-%d.txt" % align)
                path.write_bytes(b"xx" + base64.b64encode(piece) + b"yy")
                self.assertTrue(proof.file_contains_password(str(path), password), align)
                path.write_bytes(base64.urlsafe_b64encode(piece))
                self.assertTrue(proof.file_contains_password(str(path), password), align)
                path.unlink()

            span = root / "span.bin"
            head = b"Q" * (proof.SCAN_CHUNK_BYTES - 4)
            span.write_bytes(head + password.encode("utf-8") + b"tail")
            self.assertTrue(proof.file_contains_password(str(span), password))
            span.unlink()

            named = root / (password + ".txt")
            named.write_text("clean", encoding="utf-8")
            hits = proof.scan_run_artifacts(tmp, password)
            self.assertEqual(hits, ["redacted"])
            self.assertNotIn(password, " ".join(hits))
            named.unlink()

            link = root / "leak.link"
            link.symlink_to(root / "missing")
            with self.assertRaises(RuntimeError) as ctx:
                proof.scan_run_artifacts(tmp, password)
            self.assertIn("symlink", str(ctx.exception))
            self.assertNotIn(password, str(ctx.exception))
            link.unlink()

            sock = root / "qmp-boot.sock"
            raw_sock = socket.socket(socket.AF_UNIX)
            raw_sock.bind(str(sock))
            raw_sock.close()
            self.assertEqual(proof.scan_run_artifacts(tmp, password), [])
            self.assertFalse(sock.exists())

            fifo = root / "unexpected.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(RuntimeError):
                proof.scan_run_artifacts(tmp, password)
            fifo.unlink()

            with self.assertRaises(ValueError):
                proof.scan_run_artifacts(tmp, "")
            with self.assertRaises(RuntimeError):
                proof.scan_run_artifacts(str(root / "not-a-dir"), password)

        runner = str(Path(proof.__file__))
        with tempfile.TemporaryDirectory() as tmp:
            leak = Path(tmp) / "note.txt"
            leak.write_text("prefix ScanToken-Aa1 suffix", encoding="utf-8")
            hit = subprocess.run(
                [sys.executable, runner, "--scan-only", tmp],
                input="ScanToken-Aa1\r\n",
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(hit.returncode, 1)
            self.assertIn("note.txt", hit.stdout + hit.stderr)
            self.assertNotIn("ScanToken-Aa1", hit.stdout + hit.stderr)
            leak.write_text("clean", encoding="utf-8")
            clean = subprocess.run(
                [sys.executable, runner, "--scan-only", tmp],
                input="ScanToken-Aa1\n",
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(clean.returncode, 0, clean.stderr)
            self.assertIn("PASS", clean.stdout)
        self.assertEqual(proof.cmd_scan_only([]), 2)
        self.assertEqual(proof.cmd_scan_only(["a", "b"]), 2)
        with tempfile.TemporaryDirectory() as empty_dir:
            empty = subprocess.run(
                [sys.executable, runner, "--scan-only", empty_dir],
                input="\n",
                capture_output=True,
                text=True,
                timeout=30,
            )
        self.assertEqual(empty.returncode, 2)

    def test_host_timeouts_reject_non_finite_and_qemu_img_timeout_skips_qemu(self):
        for bad in (True, False, None, 0, -1, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                proof.run_cmd(["/bin/true"], timeout=bad)
        ok = proof.run_cmd(["/bin/true"], timeout=proof.DEFAULT_HOST_TIMEOUT)
        self.assertEqual(ok.returncode, 0)
        source = Path(proof.__file__).read_text(encoding="utf-8")
        import ast
        tree = ast.parse(source)
        missing = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "run_cmd":
                if not any(kw.arg == "timeout" for kw in node.keywords):
                    missing.append(node.lineno)
        self.assertEqual(missing, [])

        with tempfile.TemporaryDirectory() as tmp:
            def fake_run(argv, **kwargs):
                if argv and argv[0] == proof.QEMU_IMG:
                    raise subprocess.TimeoutExpired(argv, proof.QEMU_IMG_CREATE_TIMEOUT)
                return subprocess.CompletedProcess(argv, 0, "", "")

            with mock.patch.object(proof, "run_cmd", side_effect=fake_run), \
                 mock.patch.object(proof, "VM") as vm_cls, \
                 mock.patch.object(proof, "make_proof") as make_proof:
                disk, res = proof.step_install(
                    "vm", ("/code", "/vars"), tmp, tmp, 30, os.path.join(tmp, "proof.img"), 1024,
                    seed_image=os.path.join(tmp, "run-seed.img"),
                )
            self.assertIsNone(disk)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("timed out", res["error"])
            vm_cls.assert_not_called()
            make_proof.assert_not_called()

    def test_history_snapshot_fail_closed_and_host_dnf5(self):
        header = "ID Command line Date and time Action(s) Altered"
        row = "5 upgrade 2026-12-13 01:02:03 Upgrade 1"
        self.assertTrue(proof.valid_history_snapshot("", ""))
        self.assertTrue(proof.valid_history_snapshot("\n", " \n"))
        self.assertTrue(proof.valid_history_snapshot(header + "\n" + row + "\n", ""))
        self.assertFalse(proof.valid_history_snapshot(header + "\n" + row + "\n", "error"))
        self.assertFalse(proof.valid_history_snapshot("| ID | Command line |\n| 5 | upgrade |\n", ""))
        self.assertFalse(proof.valid_history_snapshot(header + "\nbad\n", ""))
        self.assertFalse(proof.valid_history_snapshot(None, ""))
        host_excerpt = (
            " ID Command line                          Date and time       Action(s)  Altered\n"
            "160 dnf upgrade --refresh grok-bot        2026-12-12 21:01:29 U                2\n"
            "156 dnf upgrade -y --disable-repo=cursor, 2026-12-09 23:52:43 I, U            21\n"
        )
        self.assertTrue(proof.valid_history_snapshot(host_excerpt, ""))
        if not os.path.isfile("/usr/bin/dnf5"):
            self.skipTest("dnf5 is missing")
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["HOME"] = tmp
            env["XDG_STATE_HOME"] = os.path.join(tmp, "state")
            proc = subprocess.run(
                ["/usr/bin/dnf5", "history", "list"],
                capture_output=True,
                text=True,
                timeout=60,
                env=env,
            )
            accepted = proof.valid_history_snapshot(proc.stdout, proc.stderr)
            if proc.returncode == 0 and not proc.stderr.strip():
                self.assertTrue(accepted)
            else:
                self.assertFalse(accepted)

    def test_stock_units_modes_and_mode_pre_perms(self):
        allowed = (
            ("security", "dnf5-automatic.service", "SEC"),
            ("security", "dnf-automatic.service", "SECDNF"),
            ("all", "dnf-automatic.service", "ALL"),
            ("all", "dnf5-automatic.service", "ALLDNF5"),
        )
        for mode, unit, tag in allowed:
            script = proof.build_guest_su_run_mode_script(mode, unit, tag)
            self.assertIn(unit, script)
            self.assertNotIn("absent", script)
            self.assertNotIn("exit 0", script)
        with self.assertRaises(ValueError):
            proof.build_guest_su_run_mode_script("off", "dnf5-automatic.service", "OFF")
        stock_src = inspect.getsource(proof.step_stock_units)
        self.assertLess(stock_src.index("su-run-sec.sh"), stock_src.index("su-run-sec-dnf.sh"))
        self.assertLess(stock_src.index("su-run-all.sh"), stock_src.index("su-run-all-dnf5.sh"))
        self.assertIn('sudo bash /mnt/aosproof/su-run-sec-dnf.sh', stock_src)
        self.assertIn('sudo bash /mnt/aosproof/su-run-all-dnf5.sh', stock_src)
        mode_pre = inspect.getsource(proof.make_proof)
        self.assertIn("chown root:qa", mode_pre)
        self.assertIn("chmod 1775", mode_pre)
        self.assertIn("chmod 0644", mode_pre)
        self.assertNotIn("chmod 1775", proof.build_guest_mode_script("security"))
        self.assertNotIn("chmod 1775", proof.build_guest_autoupdate_set_script("SU_SET_OFF", "off", "set_off_prompt_state"))

    def test_avalonos_effective_url_has_no_static_fallback(self):
        good = "\n".join([
            "repoinfo_rc=0",
            "baseurl=https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/",
            "metalink=",
            "effective_url=https://avalonwavesoftware.github.io/AvalonOS/repo/44/x86_64/",
            "hosts_line=10.0.2.100 avalonwavesoftware.github.io",
        ])
        self.assertTrue(proof.avalonos_controlled_repo_ok(good))
        self.assertFalse(proof.avalonos_controlled_repo_ok(good.replace(
            "effective_url=https://avalonwavesoftware.github.io/AvalonOS/repo/44/x86_64/",
            "effective_url=",
        )))
        self.assertFalse(proof.avalonos_controlled_repo_ok(good.replace(
            "hosts_line=10.0.2.100 avalonwavesoftware.github.io",
            "hosts_line=10.0.2.100 other.example",
        )))
        py = proof.build_guest_ar_effective_py()
        self.assertNotIn("if not effective", py)
        self.assertIn("skip_if_unavailable=1", py)
        ok = proof.build_guest_ar_run_ok_script()
        self.assertLess(ok.index("AR_EFFECTIVE.txt"), ok.index("dnf5 clean metadata --repo=avalonos"))
        unreach = proof.build_guest_ar_run_unreach_script()
        self.assertIn("/usr/bin/timeout %d" % proof.AR_PROBE_TIMEOUT, unreach)
        self.assertIn("--setopt=avalonos.skip_if_unavailable=0", unreach)

    def test_shred_evidence_mode_and_umask_restored(self):
        password = "ShredToken-Aa1"
        with tempfile.TemporaryDirectory() as tmp:
            secret = os.path.join(tmp, "proof.img")
            with open(secret, "wb") as fh:
                fh.write(password.encode("utf-8"))
            self.assertEqual(proof.retire_proof_image(secret), "")
            self.assertFalse(os.path.exists(secret))
            os.mkdir(os.path.join(tmp, "not-a-file.img"))
            note = proof.retire_proof_image(os.path.join(tmp, "not-a-file.img"))
            self.assertIn("failed to shred", note)
            self.assertNotIn(password, note)
            evidence = os.path.join(tmp, "evidence-fresh.txt")
            proof.write_evidence_file(evidence, "hello\n", {"install completed rc 0": True})
            self.assertEqual(os.stat(evidence).st_mode & 0o777, 0o600)
            self.assertIn("CHECK install completed rc 0: PASS", Path(evidence).read_text(encoding="utf-8"))
            pw_file = os.path.join(tmp, "left.pw")
            Path(pw_file).write_text("x", encoding="ascii")
            proof.write_sha256sums(tmp)
            sums = Path(tmp, "SHA256SUMS").read_text(encoding="utf-8")
            self.assertEqual(os.stat(os.path.join(tmp, "SHA256SUMS")).st_mode & 0o777, 0o600)
            self.assertNotIn("left.pw", sums)
            self.assertNotIn("proof.img", sums)
            link = os.path.join(tmp, "evidence.link")
            os.symlink(evidence, link)
            with self.assertRaises(OSError):
                proof.write_evidence_file(link, "x\n", {"ok": True})

        before = os.umask(0o022)
        os.umask(before)
        try:
            os.umask(0o022)
            self.assertEqual(proof.main(["--avalonos-test-pkg=bad pkg"]), 2)
            restored = os.umask(0o022)
            self.assertEqual(restored, 0o022)
        finally:
            os.umask(before)


def _lvm_text(seqno, root_pe, var_pe=1, segment_count=1, include_var=True, extent_count=1):
    """One LVM2 metadata document. extent_size is 8192 sectors and pe_start is 2048."""
    segments = ["segment1 { start_extent = 0 extent_count = %d type = \"striped\" stripe_count = 1 stripes = [\"pv0\", %d] }" % (extent_count, root_pe)]
    if segment_count != 1:
        segments.append("segment2 { start_extent = %d extent_count = 1 type = \"striped\" stripe_count = 1 stripes = [\"pv0\", 9] }" % extent_count)
    var = ""
    if include_var:
        var = """
var {
id = "var"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
segment_count = 1
segment1 { start_extent = 0 extent_count = 1 type = "striped" stripe_count = 1 stripes = ["pv0", %d] }
}
""" % var_pe
    return """
vg0 {
id = "vg"
seqno = %d
format = "lvm2"
status = ["RESIZEABLE", "READ", "WRITE"]
flags = []
extent_size = 8192
max_lv = 0
max_pv = 0
metadata_copies = 0
physical_volumes {
pv0 {
id = "pv"
device = "/dev/vda3"
status = ["ALLOCATABLE"]
flags = []
dev_size = 33554432
pe_start = 2048
pe_count = 4096
}
}
logical_volumes {
root {
id = "root"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
segment_count = %d
%s
}
%s
}
}
# Generated by LVM2 version 2.03.38(2) (2025-11-05): Mon Dec 14 01:02:03 2026

contents = "Text Format Volume Group"
version = 1

description = ""

creation_host = "localhost.localdomain"\t# Linux localhost 6.17.1 #1 SMP x86_64
creation_time = 1797231723\t# Mon Dec 14 01:02:03 2026
""" % (seqno, segment_count, "\n".join(segments), var)


def _lvm_blob(copies):
    """Pack metadata copies into a 1 MiB PV image. Text starts at metadata offset 512."""
    blob = bytearray(proof.INSTALL_DISK_PROBE_BYTES)
    sector = bytearray(512)
    sector[0:8] = b"LABELONE"
    struct.pack_into("<Q", sector, 8, 1)
    struct.pack_into("<I", sector, 20, 32)
    sector[24:32] = b"LVM2 001"
    sector[32:64] = b"0123456789ABCDEF0123456789ABCDEF"
    struct.pack_into("<Q", sector, 64, 32 * 1024 * 1024)
    struct.pack_into("<QQ", sector, 72, 1024 * 1024, 0)
    struct.pack_into("<QQ", sector, 88, 0, 0)
    mda_off = 4096
    mda_size = 1044480
    struct.pack_into("<QQ", sector, 104, mda_off, mda_size)
    struct.pack_into("<QQ", sector, 120, 0, 0)
    blob[512:1024] = sector
    header = bytearray(512)
    header[4:20] = b" LVM2 x[5A%r0N*>"
    struct.pack_into("<I", header, 20, 1)
    struct.pack_into("<Q", header, 24, mda_off)
    struct.pack_into("<Q", header, 32, mda_size)
    cursor = 512
    for index, text in enumerate(copies):
        raw = text.encode("ascii") + b"\x00"
        abs_off = mda_off + cursor
        blob[abs_off:abs_off + len(raw)] = raw
        struct.pack_into("<QQII", header, 40 + index * 24, cursor, len(raw), 0, 0)
        cursor += (len(raw) + 511) & ~511
    blob[mda_off:mda_off + 512] = header
    return bytes(blob)


def _gpt_blob(start_lba, last_lba, copies=1):
    blob = bytearray(proof.INSTALL_DISK_PROBE_BYTES)
    blob[512:520] = b"EFI PART"
    struct.pack_into("<I", blob, 512 + 12, 92)
    struct.pack_into("<Q", blob, 512 + 72, 2)
    struct.pack_into("<I", blob, 512 + 80, 128)
    struct.pack_into("<I", blob, 512 + 84, 128)

    def guid_bytes(text):
        raw = bytes.fromhex(text.replace("-", ""))
        d1 = int.from_bytes(raw[0:4], "big")
        d2 = int.from_bytes(raw[4:6], "big")
        d3 = int.from_bytes(raw[6:8], "big")
        return struct.pack("<IHH", d1, d2, d3) + raw[8:]

    efi = 1024
    blob[efi:efi + 16] = guid_bytes("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
    struct.pack_into("<QQ", blob, efi + 32, 2048, 4095)
    for index in range(copies):
        ent = 1024 + (index + 1) * 128
        blob[ent:ent + 16] = guid_bytes(proof.LVM_PART_TYPE)
        struct.pack_into("<QQ", blob, ent + 32, start_lba, last_lba)
    return bytes(blob)


def _stat_text(kind, mode, uid, size):
    return (
        "Inode: 12   Type: %s    Mode:  %s   Flags: 0x80000\n"
        "Generation: 0    Version: 0x00000000:00000000\n"
        "User:  %d   Group:     0   Project:     0   Size: %d\n"
    ) % (kind, mode, uid, size)


class InstallDiskProofTests(unittest.TestCase):
    def test_lvm_keeps_highest_seqno(self):
        blob = _lvm_blob([_lvm_text(1, 0), _lvm_text(4, 2, var_pe=3)])
        layout = proof.parse_lvm_metadata_blob(blob)
        self.assertEqual(layout["seqno"], 4)
        self.assertEqual(layout["pe_start"], 2048)
        self.assertEqual(layout["extent_size"], 8192)
        # pe_start + 2 extents, in bytes.
        self.assertEqual(layout["lvs"]["root"]["offset"], (2048 + 2 * 8192) * 512)
        self.assertEqual(layout["lvs"]["var"]["offset"], (2048 + 3 * 8192) * 512)

    def test_lvm_rejects_multi_segment_and_missing_lv(self):
        with self.assertRaises(proof.InstallDiskError) as multi:
            proof.lvm_layout_from_text(_lvm_text(3, 0, segment_count=2))
        self.assertIn("multi-segment", str(multi.exception))
        with self.assertRaises(proof.InstallDiskError) as missing:
            proof.lvm_layout_from_text(_lvm_text(3, 0, include_var=False))
        self.assertIn("lv missing", str(missing.exception))
        # A stale multi-segment copy does not override a newer linear copy.
        blob = _lvm_blob([
            _lvm_text(1, 0, segment_count=2),
            _lvm_text(5, 1),
        ])
        layout = proof.parse_lvm_metadata_blob(blob)
        self.assertEqual(layout["seqno"], 5)
        # The newest copy is authoritative even when it is the one that is invalid.
        bad = _lvm_blob([_lvm_text(2, 0), _lvm_text(9, 0, include_var=False)])
        with self.assertRaises(proof.InstallDiskError) as newest:
            proof.parse_lvm_metadata_blob(bad)
        self.assertIn("lv missing", str(newest.exception))

    def _install_fixture(self, marker="ok", missing_logs=(), completion=True, symlink_log=False, empty_logs=()):
        part_start = 2048 * 512
        part_bytes = 32 * 1024 * 1024
        gpt = _gpt_blob(2048, 2048 + (part_bytes // 512) - 1)
        lvm = _lvm_blob([_lvm_text(1, 0, var_pe=1)])
        root_off = part_start + (2048 + 0 * 8192) * 512
        var_off = part_start + (2048 + 1 * 8192) * 512

        def fake_extract(src, dest, offset, length, timeout):
            self.assertGreater(timeout, 0)
            payload = b"\x00"
            if offset == 0:
                payload = gpt
            elif offset == part_start:
                payload = lvm
            elif offset not in (root_off, var_off):
                raise AssertionError("unexpected extract offset %s" % offset)
            with open(dest, "wb") as fh:
                fh.write(payload)

        def fake_debugfs(image, request):
            if request.startswith("stat /"):
                rel = request[len("stat /"):]
                if rel == proof.INSTALL_MARKER_PATH:
                    if marker == "missing":
                        return subprocess.CompletedProcess(
                            [], 0, "", "debugfs 1.47.3 (8-Jul-2025)\n/%s: File not found by ext2_lookup \n" % rel,
                        )
                    return subprocess.CompletedProcess([], 0, _stat_text("regular", "0600", 0, 4), "debugfs 1.47\n")
                if rel in missing_logs:
                    return subprocess.CompletedProcess(
                        [], 0, "", "debugfs 1.47.3 (8-Jul-2025)\n/%s: File not found by ext2_lookup \n" % rel,
                    )
                if rel in empty_logs:
                    return subprocess.CompletedProcess([], 0, _stat_text("regular", "0600", 0, 0), "debugfs 1.47\n")
                if symlink_log and rel == "root/avalonos-post.log":
                    return subprocess.CompletedProcess([], 0, _stat_text("symlink", "0777", 0, 12), "debugfs 1.47\n")
                return subprocess.CompletedProcess([], 0, _stat_text("regular", "0644", 0, 40), "debugfs 1.47\n")
            if request == "cat /root/avalonos-post.log":
                if symlink_log:
                    raise AssertionError("debugfs cat followed a symlink")
                body = "noise\nAvalonOS packages installed\n" if completion else "noise\nnot finished\n"
                return subprocess.CompletedProcess([], 0, body, "debugfs 1.47\n")
            raise AssertionError(request)

        return fake_extract, fake_debugfs

    def _verify(self, **kwargs):
        fake_extract, fake_debugfs = self._install_fixture(**kwargs)
        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "disk.qcow2")
            with open(disk, "wb") as fh:
                fh.write(b"qcow")
            with mock.patch.object(proof, "qemu_img_extract_range", side_effect=fake_extract), \
                 mock.patch.object(proof, "debugfs_read_only", side_effect=fake_debugfs):
                checks, err = proof.verify_installed_disk(disk, tmp)
            leftover = [name for name in os.listdir(tmp) if name.endswith(".raw")]
        return checks, err, leftover

    def test_install_checks_pass_when_logs_and_marker_are_present(self):
        checks, err, leftover = self._verify()
        self.assertIsNone(err)
        self.assertEqual(checks, {
            "post sections completed": True,
            "hardening marker present": True,
        })
        self.assertEqual(leftover, [])

    def test_install_empty_nochroot_log_passes_but_other_empty_logs_fail(self):
        checks, err, leftover = self._verify(empty_logs={"root/avalonos-nochroot.log"})
        self.assertIsNone(err)
        self.assertTrue(all(checks.values()))
        for rel in ("root/avalonos-post.log", "root/avalonos-hw-post.log", "root/avalonos-final-post.log"):
            checks, err, leftover = self._verify(empty_logs={rel})
            self.assertFalse(checks["post sections completed"], rel)
            self.assertIn("post sections", err)

    def test_install_checks_fail_when_marker_or_logs_are_missing(self):
        checks, err, leftover = self._verify(marker="missing")
        self.assertFalse(checks["hardening marker present"])
        self.assertTrue(checks["post sections completed"])
        self.assertIn("hardening marker", err)
        self.assertEqual(leftover, [])

        checks, err, leftover = self._verify(missing_logs={"root/avalonos-hw-post.log"})
        self.assertFalse(checks["post sections completed"])
        self.assertTrue(checks["hardening marker present"])
        self.assertIn("post sections", err)
        self.assertNotIn("AvalonOS packages installed", err)

        checks, err, leftover = self._verify(missing_logs={"root/avalonos-final-post.log"})
        self.assertFalse(checks["post sections completed"])
        self.assertIsNotNone(err)

        checks, err, leftover = self._verify(completion=False)
        self.assertFalse(checks["post sections completed"])
        self.assertTrue(checks["hardening marker present"])
        self.assertNotIn("not finished", err)
        self.assertEqual(leftover, [])

        checks, err, leftover = self._verify(symlink_log=True)
        self.assertFalse(checks["post sections completed"])
        self.assertEqual(leftover, [])

    def test_install_temp_files_removed_when_extract_raises(self):
        created = []

        def fake_extract(src, dest, offset, length, timeout):
            with open(dest, "wb") as fh:
                fh.write(b"raw-disk-bytes")
            created.append(dest)
            raise RuntimeError("injected")

        with tempfile.TemporaryDirectory() as tmp:
            disk = os.path.join(tmp, "disk.qcow2")
            with open(disk, "wb") as fh:
                fh.write(b"qcow")
            with mock.patch.object(proof, "qemu_img_extract_range", side_effect=fake_extract):
                checks, err = proof.verify_installed_disk(disk, tmp)
            self.assertTrue(created)
            self.assertTrue(all(not os.path.exists(path) for path in created))
            self.assertEqual([name for name in os.listdir(tmp) if name.endswith(".raw")], [])
        self.assertFalse(checks["post sections completed"])
        self.assertFalse(checks["hardening marker present"])
        self.assertEqual(err, "installed disk: verification failed")
        self.assertNotIn("raw-disk-bytes", err)

    def test_extract_refuses_symlink_and_reads_a_real_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "disk.qcow2")
            with open(src, "wb") as fh:
                fh.write(b"not-a-qcow")
            secret = os.path.join(tmp, "secret")
            with open(secret, "wb") as fh:
                fh.write(b"SECRET")
            dest = os.path.join(tmp, "out.raw")
            os.symlink(secret, dest)
            with self.assertRaises(proof.InstallDiskError):
                proof.qemu_img_extract_range(src, dest, 0, 512, 30)
            self.assertEqual(Path(secret).read_bytes(), b"SECRET")

        if not (os.path.isfile(proof.QEMU_IMG) and os.access(proof.QEMU_IMG, os.X_OK)):
            self.skipTest("qemu-img is missing")
        with tempfile.TemporaryDirectory() as tmp:
            raw = os.path.join(tmp, "in.raw")
            qcow = os.path.join(tmp, "in.qcow2")
            data = bytearray(2 * 1024 * 1024)
            data[1024 * 1024:1024 * 1024 + 4] = b"MARK"
            with open(raw, "wb") as fh:
                fh.write(data)
            subprocess.run(
                [proof.QEMU_IMG, "convert", "-f", "raw", "-O", "qcow2", raw, qcow],
                check=True, timeout=60,
            )
            dest = os.path.join(tmp, "range.raw")
            proof.qemu_img_extract_range(qcow, dest, 1024 * 1024, 4096, 60)
            self.assertEqual(Path(dest).read_bytes()[:4], b"MARK")
            self.assertEqual(os.path.getsize(dest), 4096)
            os.unlink(dest)

    def test_gpt_parser_matches_sfdisk(self):
        sfdisk = "/usr/sbin/sfdisk"
        if not (os.path.isfile(sfdisk) and os.access(sfdisk, os.X_OK)):
            self.skipTest("sfdisk is missing")
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, "disk.raw")
            with open(image, "wb") as fh:
                fh.truncate(64 * 1024 * 1024)
            script = "label: gpt\nstart=2048, size=65536, type=%s\n" % proof.LVM_PART_TYPE
            proc = subprocess.run(
                [sfdisk, image], input=script, text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(image, "rb") as fh:
                blob = fh.read(proof.INSTALL_DISK_PROBE_BYTES)
            part = proof.parse_gpt_lvm_partition(blob)
            self.assertEqual(part["start"], 2048 * 512)
            self.assertEqual(part["size"], 65536 * 512)
            two = _gpt_blob(2048, 4095, copies=2)
            with self.assertRaises(proof.InstallDiskError):
                proof.parse_gpt_lvm_partition(two)

    def test_real_debugfs_sees_post_logs_and_marker(self):
        if not (os.path.isfile(proof.MKE2FS) and os.access(proof.MKE2FS, os.X_OK)
                and os.path.isfile(proof.DEBUGFS) and os.access(proof.DEBUGFS, os.X_OK)):
            self.skipTest("mke2fs or debugfs is missing")
        with tempfile.TemporaryDirectory() as tmp:
            root_tree = os.path.join(tmp, "rootfs")
            var_tree = os.path.join(tmp, "varfs")
            os.makedirs(os.path.join(root_tree, "root"))
            os.makedirs(os.path.join(var_tree, "lib", "avalonos"))
            bodies = {
                "avalonos-nochroot.log": "nochroot\n",
                "avalonos-post.log": "transaction\nAvalonOS packages installed\n",
                "avalonos-hw-post.log": "hw\n",
                "avalonos-final-post.log": "final\n",
            }
            for name, body in bodies.items():
                path = os.path.join(root_tree, "root", name)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(body)
            marker = os.path.join(var_tree, "lib", "avalonos", "hardening.ok")
            with open(marker, "w", encoding="utf-8") as fh:
                fh.write("ok\n")
            root_img = os.path.join(tmp, "root.img")
            var_img = os.path.join(tmp, "var.img")
            for tree, image in ((root_tree, root_img), (var_tree, var_img)):
                proc = subprocess.run(
                    [proof.MKE2FS, "-q", "-t", "ext4", "-b", "1024", "-d", tree, "-F", image, "8192"],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
            for request in (
                "set_inode_field /lib/avalonos/hardening.ok uid 0",
                "set_inode_field /lib/avalonos/hardening.ok mode 0100600",
            ):
                proc = subprocess.run(
                    [proof.DEBUGFS, "-w", "-R", request, var_img],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
            checks = proof.inspect_install_filesystems(root_img, var_img)
            self.assertEqual(checks, {
                "post sections completed": True,
                "hardening marker present": True,
            })

    def test_lvm_footer_rules(self):
        layout = proof.lvm_layout_from_text(_lvm_text(3, 0))
        self.assertEqual(layout["seqno"], 3)
        base = _lvm_text(3, 0)
        bad_docs = (
            base + 'unknown_key = "x"\n',
            base.replace('contents = "Text Format Volume Group"', 'contents = "Other"'),
            base.replace("version = 1", "version = 2"),
            base.replace("vg0 {", "creation_host {").replace('creation_host = "localhost.localdomain"', ""),
            base.replace('contents = "Text Format Volume Group"', ""),
            base.replace("version = 1", ""),
            base.replace("version = 1", 'version = "1"'),
            base.replace('description = ""', "description = 5"),
            base + _lvm_text(4, 0).split("# Generated")[0].replace("vg0 {", "vg1 {"),
            "contents = \"Text Format Volume Group\"\nversion = 1\n",
        )
        for doc in bad_docs:
            with self.assertRaises(proof.InstallDiskError):
                proof.lvm_layout_from_text(doc)
            with self.assertRaises(proof.InstallDiskError):
                proof._seqno_from_text(doc)

    def test_lvm_negative_number_parses(self):
        doc = _lvm_text(3, 0).replace("max_lv = 0", "max_lv = -1")
        self.assertEqual(proof.lvm_layout_from_text(doc)["seqno"], 3)
        with self.assertRaises(proof.InstallDiskError):
            proof.lvm_layout_from_text(_lvm_text(3, 0).replace("max_lv = 0", "max_lv = -"))

    def test_debugfs_mode_keeps_special_bits_and_stderr_is_strict(self):
        def run(rc, out, err):
            with mock.patch.object(proof, "debugfs_read_only",
                                   return_value=subprocess.CompletedProcess([], rc, out, err)):
                return proof._inode_from_debugfs("/img", "x")
        ino = run(0, _stat_text("regular", "04600", 0, 4), "debugfs 1.47.3 (8-Jul-2025)\n")
        self.assertEqual(ino["mode"], 0o4600)
        self.assertIsNone(run(0, "", "debugfs 1.47.3 (8-Jul-2025)\n/x: File not found by ext2_lookup \n"))
        for rc, out, err in (
            (1, "", "debugfs 1.47.3 (8-Jul-2025)\n/x: File not found by ext2_lookup \n"),
            (0, "", "debugfs 1.47.3 (8-Jul-2025)\n/x: File not found by ext2_lookup \nextra\n"),
            (0, _stat_text("regular", "0600", 0, 4), "debugfs 1.47.3 (8-Jul-2025)\nchecksum error\n"),
            (0, "", ""),
        ):
            with self.assertRaises(proof.InstallDiskError):
                run(rc, out, err)

    def test_step_install_wires_disk_verification(self):
        cases = (
            (({"post sections completed": False, "hardening marker present": True}, "installed disk: post sections incomplete"), None),
            (InstallDiskBoom, None),
            (({"post sections completed": True, "hardening marker present": True}, None), "disk"),
        )
        for verify, expect in cases:
            with tempfile.TemporaryDirectory() as tmp:
                for sub in ("boot/f", "iso/f"):
                    os.makedirs(os.path.join(tmp, sub))
                with open(os.path.join(tmp, "boot/f/cmdline.txt"), "w") as fh:
                    fh.write("inst.ks=x\n")
                vm = mock.MagicMock()
                vm.wait_exit.return_value = 0
                kw = {"side_effect": proof.InstallDiskError("boom")} if verify is InstallDiskBoom else {"return_value": verify}
                with mock.patch.object(proof, "run_cmd", return_value=subprocess.CompletedProcess([], 0, "", "")), \
                     mock.patch.object(proof, "VM", return_value=vm), \
                     mock.patch.object(proof, "make_proof"), \
                     mock.patch.object(proof, "retire_proof_image", return_value=""), \
                     mock.patch.object(proof, "verify_installed_disk", **kw) as ver:
                    disk, res = proof.step_install(
                        "vm", ("/code", "/vars"), tmp, tmp, 30, os.path.join(tmp, "proof.img"), 1024,
                    )
                ver.assert_called_once()
                if expect is None:
                    self.assertIsNone(disk)
                    self.assertEqual(res["status"], "FAIL")
                    self.assertTrue(res["checks"]["install completed rc 0"])
                    self.assertFalse(all(res["checks"].values()))
                else:
                    self.assertTrue(disk.endswith("vm.qcow2"))
                    self.assertEqual(res["status"], "PASS")

    def test_real_debugfs_negative_cases(self):
        if not (os.path.isfile(proof.MKE2FS) and os.access(proof.MKE2FS, os.X_OK)
                and os.path.isfile(proof.DEBUGFS) and os.access(proof.DEBUGFS, os.X_OK)):
            self.skipTest("mke2fs or debugfs is missing")
        good = {
            "avalonos-nochroot.log": "nochroot\n",
            "avalonos-post.log": "transaction\nAvalonOS packages installed\n",
            "avalonos-hw-post.log": "hw\n",
            "avalonos-final-post.log": "final\n",
        }
        variants = (
            ("missing log", {"drop": "avalonos-hw-post.log"}, "post sections completed"),
            ("empty log", {"empty": "avalonos-final-post.log"}, "post sections completed"),
            ("no completion line", {"post": "transaction\nnot done\n"}, "post sections completed"),
            ("symlink post log", {"symlink": True}, "post sections completed"),
            ("marker bad mode", {"mode": "0100644"}, "hardening marker present"),
            ("marker non-root", {"uid": "1000"}, "hardening marker present"),
            ("marker missing", {"nomarker": True}, "hardening marker present"),
            ("empty hw log", {"empty": "avalonos-hw-post.log"}, "post sections completed"),
        )
        for label, v, failed in variants:
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                root_tree = os.path.join(tmp, "rootfs")
                var_tree = os.path.join(tmp, "varfs")
                os.makedirs(os.path.join(root_tree, "root"))
                os.makedirs(os.path.join(var_tree, "lib", "avalonos"))
                for name, body in good.items():
                    if v.get("drop") == name:
                        continue
                    if name == "avalonos-post.log" and "post" in v:
                        body = v["post"]
                    if v.get("empty") == name:
                        body = ""
                    path = os.path.join(root_tree, "root", name)
                    if name == "avalonos-post.log" and v.get("symlink"):
                        with open(os.path.join(root_tree, "root", "real.log"), "w") as fh:
                            fh.write(body)
                        os.symlink("real.log", path)
                        continue
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(body)
                if not v.get("nomarker"):
                    with open(os.path.join(var_tree, "lib", "avalonos", "hardening.ok"), "w") as fh:
                        fh.write("ok\n")
                root_img = os.path.join(tmp, "root.img")
                var_img = os.path.join(tmp, "var.img")
                for tree, image in ((root_tree, root_img), (var_tree, var_img)):
                    proc = subprocess.run(
                        [proof.MKE2FS, "-q", "-t", "ext4", "-b", "1024", "-d", tree, "-F", image, "8192"],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                if not v.get("nomarker"):
                    for request in (
                        "set_inode_field /lib/avalonos/hardening.ok uid %s" % v.get("uid", "0"),
                        "set_inode_field /lib/avalonos/hardening.ok mode %s" % v.get("mode", "0100600"),
                    ):
                        proc = subprocess.run(
                            [proof.DEBUGFS, "-w", "-R", request, var_img],
                            capture_output=True, text=True, timeout=30,
                        )
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                checks = proof.inspect_install_filesystems(root_img, var_img)
                self.assertFalse(checks[failed], label)
                other = ({"post sections completed", "hardening marker present"} - {failed}).pop()
                self.assertTrue(checks[other], label)


class ProofScriptModeTests(unittest.TestCase):
    def test_proof_scripts_are_world_readable_under_umask_077(self):
        seen = {}

        def fake_run(argv, **kwargs):
            if argv and argv[0] == proof.DEBUGFS:
                req = argv[3]
                source = req.split(" ")[1]
                seen[req.split(" ")[2]] = os.stat(source).st_mode & 0o7777
                return subprocess.CompletedProcess(argv, 0, "Allocated inode: 12\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "tls"))
            with open(os.path.join(tmp, "tls", "ca.pem"), "w", encoding="ascii") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n")
            old = os.umask(0o077)
            try:
                with mock.patch.object(proof, "run_cmd", side_effect=fake_run):
                    proof.make_proof(os.path.join(tmp, "proof.img"), tmp)
            finally:
                os.umask(old)
        self.assertIn("/updateall-plan.sh", seen)
        self.assertTrue(seen)
        self.assertEqual(set(seen.values()), {0o644})


class InstallDiskBoom(Exception):
    pass


class Upgraded040HeldBackPackageTests(unittest.TestCase):
    @staticmethod
    def _repo_conf() -> str:
        return (
            "[avalonos]\n"
            "enabled=1\n"
            "gpgcheck=1\n"
            "repo_gpgcheck=1\n"
            "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-test\n"
            "sslverify=1\n"
        )

    def _make_upgrade_ev(
        self,
        *,
        pkg: str = "avalonos-docs",
        before_body: str | None = None,
        after_body: str | None = None,
        held_version: str = "0.4.0",
    ) -> str:
        repo_conf = self._repo_conf()
        if before_body is None:
            before_body = (
                f"{pkg}-{held_version}-1.fc44.noarch\n"
                "held_before_truncated=0\n"
                "held_before_rc=0\n"
                "held_before_reader_rc=0"
            )
        if after_body is None:
            after_body = (
                f"{pkg}-{held_version}-1.fc44.noarch\n"
                "held_after_truncated=0\n"
                "held_after_rc=0\n"
                "held_after_reader_rc=0"
            )
        return "\n".join([
            "=== SECTION: vm_tls ===", "curl_rc=0",
            "=== SECTION: avalonos_before ===",
            "avalonos-0.4.0-1.fc44.noarch",
            "avalonos-rs-0.4.0-1.fc44.x86_64",
            "avalonos-integrity-0.4.0-1.fc44.noarch",
            "=== SECTION: held_pkg_before ===", before_body,
            "=== SECTION: avalonos_repo_before ===", repo_conf.replace("enabled=1", "enabled=0"),
            "=== SECTION: cli_upgrade ===", "upgrade_rc=0",
            "=== SECTION: avalonos_after ===",
            "avalonos-0.4.5-2.fc44.noarch",
            "avalonos-rs-0.4.5-2.fc44.x86_64",
            "avalonos-integrity-0.4.5-2.fc44.noarch",
            "=== SECTION: held_pkg_after ===", after_body,
            "=== SECTION: avalonos_repo_after ===", repo_conf,
            "=== SECTION: boot_baseline ===", "baseline_rc=0",
        ])

    def _make_post_ev(
        self,
        *,
        rpm_lines: list[str],
        rpm_meta: list[str] | None = None,
        root_count: int = 1,
        post_root_rc: int = 0,
    ) -> str:
        if rpm_meta is None:
            rpm_meta = [
                "avalonos_rpm_truncated=0",
                "avalonos_rpm_rc=0",
                "avalonos_rpm_reader_rc=0",
            ]
        boot_id = "11111111-2222-3333-4444-555555555555"
        boot_hex = boot_id.replace("-", "")
        sc_res = json.dumps({
            "status": "ok",
            "ui_count_before": root_count,
            "ui_count_after": 0,
            "result_complete": True,
            "rpm_updated": max(root_count, 1),
            "rpm_failed": 0,
            "list_prompt_state": "prompt_seen",
            "plan_prompt_state": "prompt_seen",
            "apply_prompt_state": "prompt_seen",
            "list_post_prompt_state": "not_needed_cached",
            "app_exit_rc": 0,
        })
        hist_entry = json.dumps({"verb": "update-all", "result": "ok", "outcome": {"rpm": {"updated": max(root_count, 1), "failed": 0}}})
        transcript = (
            "--- UPG_LIST ---\n"
            "==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\n"
            "Password: \n"
            "--- UPG_PLAN ---\n"
            "==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\n"
            "Password: \n"
            "--- UPG_APPLY ---\n"
            "==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\n"
            "Password: \n"
        )
        return "\n".join([
            "=== SECTION: boot_id_before ===", boot_id,
            "=== SECTION: list_boots_before ===", f" 0 {boot_hex} Sun 2026-12-13",
            "=== SECTION: avalonos_rpm ===", *rpm_lines, *rpm_meta,
            "=== SECTION: avalonos_repo ===", self._repo_conf(),
            "=== SECTION: pre_counts ===",
            f"root_rc=100\nroot_count={root_count}\nrepolist_rc=0",
            "=== SECTION: sc_driver_rc ===", "sc_driver_rc=0",
            "=== SECTION: sc_result_json ===", sc_res,
            "=== SECTION: prompt_transcript ===", transcript,
            "=== SECTION: post_check_update ===",
            f"post_root_rc={post_root_rc}\npost_repolist_rc=0",
            "=== SECTION: history_before ===", "history_count_before=1",
            "=== SECTION: history_after ===", "history_count_after=2",
            "=== SECTION: history_tail ===", hist_entry,
            "=== SECTION: libdnf5_perms ===",
            "ROOT dir 0 0 755 /usr/lib/sysimage/libdnf5",
            "ENTRY file 0 0 644 packages.toml",
            "=== SECTION: cis_umask ===", "umask_ok=1",
            "=== SECTION: getenforce ===", "Enforcing",
            "=== SECTION: boot_baseline ===", "baseline_rc=0",
            "=== SECTION: boot_id_after ===", boot_id,
            "=== SECTION: list_boots_after ===", f" 0 {boot_hex} Sun 2026-12-13",
        ])

    def test_u040_scripts_quote_exclude_and_rpm_queries_for_default_and_custom_pkg(self):
        for arg, expected_pkg in ((None, "avalonos-docs"), ("avalonos-leaf.pkg+1", "avalonos-leaf.pkg+1")):
            upg_body = proof.build_guest_u040_upgrade_script(arg)
            self.assertIn(f"'--exclude={expected_pkg}'", upg_body)
            self.assertIn(f"rpm -q -- '{expected_pkg}' 2>&1 | /usr/bin/python3 -c ", upg_body)
            self.assertIn(f"'{proof.RPM_QUERY_OUTPUT_CAP}' 'held_before_truncated'", upg_body)
            self.assertIn("held_before_rc=${held_before_pipe[0]:--1}", upg_body)
            self.assertIn("held_before_reader_rc=${held_before_pipe[1]:--1}", upg_body)
            self.assertIn(f"'{proof.RPM_QUERY_OUTPUT_CAP}' 'held_after_truncated'", upg_body)
            self.assertIn("held_after_rc=${held_after_pipe[0]:--1}", upg_body)
            self.assertIn("held_after_reader_rc=${held_after_pipe[1]:--1}", upg_body)
            self.assertIn("=== SECTION: held_pkg_before ===", upg_body)
            self.assertIn("=== SECTION: held_pkg_after ===", upg_body)
            upg_wrapped = proof.wrap_guest_script(upg_body, "UPG_UPGRADE")
            upg_wrapped.encode("ascii")
            res = subprocess.run(["/bin/bash", "-n"], input=upg_wrapped, text=True, capture_output=True, timeout=10)
            self.assertEqual(res.returncode, 0, res.stderr)

            post_body = proof.build_guest_u040_post_script(arg)
            self.assertIn(
                f"rpm -q -- 'avalonos' 'avalonos-rs' 'avalonos-integrity' '{expected_pkg}' 2>&1 | /usr/bin/python3 -c ",
                post_body,
            )
            self.assertIn(f"'{proof.RPM_QUERY_OUTPUT_CAP}' 'avalonos_rpm_truncated'", post_body)
            self.assertIn("avalonos_rpm_rc=${avalonos_rpm_pipe[0]:--1}", post_body)
            self.assertIn("avalonos_rpm_reader_rc=${avalonos_rpm_pipe[1]:--1}", post_body)
            post_wrapped = proof.wrap_guest_script(post_body, "UPG_POST")
            post_wrapped.encode("ascii")
            res = subprocess.run(["/bin/bash", "-n"], input=post_wrapped, text=True, capture_output=True, timeout=10)
            self.assertEqual(res.returncode, 0, res.stderr)

        pre = proof.build_guest_u040_pre_script()
        sc = proof.build_guest_u040_sc_script()
        post = proof.build_guest_u040_post_script()
        bound = "/usr/bin/timeout %d" % proof.U040_CU_TIMEOUT
        for script in (pre, post):
            self.assertIn(bound, script)
            self.assertIn("</dev/null", script)
            self.assertIn("dnf5 -q repolist --enabled", script)
            self.assertIn("dnf5 -q check-update", script)
            self.assertLess(script.index("dnf5 -q repolist --enabled"), script.index("dnf5 -q check-update"))
            self.assertIn("tail -n %d" % proof.U040_CU_STDERR_LINES, script)
            self.assertNotIn("--disablerepo", script)
            self.assertNotIn("enabled=0", script)
            self.assertNotIn("runuser", script)
            for pwf in proof.U040_PW_FILES:
                self.assertIn(pwf, script)
        self.assertEqual(proof.U040_PW_FILES, ("UPG_LIST.pw", "UPG_PLAN.pw", "UPG_APPLY.pw", "UPG_LIST_POST.pw"))
        self.assertIn('--list-action-id "' + proof.UPDATELIST_POLKIT_ACTION + '"', sc)
        self.assertIn('--list-pw-file "$P/UPG_LIST.pw"', sc)
        self.assertIn('--list-post-pw-file "$P/UPG_LIST_POST.pw"', sc)
        self.assertIn('--plan-pw-file "$P/UPG_PLAN.pw"', sc)
        self.assertIn('--apply-pw-file "$P/UPG_APPLY.pw"', sc)
        self.assertEqual(proof.U040_CU_TIMEOUT, 600)
        self.assertEqual(proof.U040_PRE_HOST_TIMEOUT, 2 * proof.U040_CU_TIMEOUT + 300)
        self.assertEqual(proof.U040_POST_HOST_TIMEOUT, proof.U040_PRE_HOST_TIMEOUT)
        step_src = inspect.getsource(proof.step_upgraded_040)
        self.assertIn("U040_PRE_HOST_TIMEOUT", step_src)
        self.assertIn("U040_POST_HOST_TIMEOUT", step_src)
        self.assertIn("begin_post_check", step_src)
        upgrade = proof.build_guest_u040_upgrade_script()
        self.assertIn("upgrade 'avalonos*' </dev/null", upgrade)
        self.assertNotIn(bound + " /usr/bin/dnf5 -y", upgrade)

    def test_invalid_held_pkg_names_rejected(self):
        bad_names = (
            "",
            "-exclude",
            "avalonos-docs;id",
            "avalonos-docs'$(id)'",
            "avalonos*",
            "avalonos-docs\nid",
            "bad pkg",
            "../etc/passwd",
            "a" * 129,
            "avalonos-d\u00f6cs",
        )
        for bad in bad_names:
            with self.assertRaises(ValueError, msg=repr(bad)):
                proof.validate_u040_held_pkg(bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                proof.build_guest_u040_upgrade_script(bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                proof.build_guest_u040_post_script(bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                proof.evaluate_upgraded_040_upgrade("", 0, held_pkg=bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                proof.evaluate_upgraded_040_evidence("", True, {}, held_pkg=bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                proof.make_proof("/nonexistent/proof.img", "/nonexistent", u040_held_pkg=bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                proof.step_upgraded_040(("/c", "/v"), "/kit", "/out", 60, "qa", "pw", 2048, 10, held_pkg=bad)
            self.assertEqual(proof.main(["--upgraded-040", "--avalonos-test-pkg=" + bad]), 2, repr(bad))

    def test_evaluate_upgraded_040_upgrade_held_back_checks_true_and_false(self):
        # Default package passes when installed at 0.4.0 before and still 0.4.0 after.
        ev_ok = self._make_upgrade_ev()
        checks_ok = proof.evaluate_upgraded_040_upgrade(ev_ok, 0)
        self.assertTrue(all(checks_ok.values()), checks_ok)
        self.assertTrue(checks_ok["held-back avalonos-docs installed at 0.4.0"])
        self.assertTrue(checks_ok["held-back avalonos-docs still 0.4.0"])

        # Custom package passes with its own check names.
        ev_custom = self._make_upgrade_ev(pkg="avalonos-custom")
        checks_custom = proof.evaluate_upgraded_040_upgrade(ev_custom, 0, held_pkg="avalonos-custom")
        self.assertTrue(all(checks_custom.values()), checks_custom)
        self.assertTrue(checks_custom["held-back avalonos-custom installed at 0.4.0"])
        self.assertTrue(checks_custom["held-back avalonos-custom still 0.4.0"])

        # Not installed at 0.4.0 fails clearly rather than silently passing.
        ev_missing_040 = self._make_upgrade_ev(
            before_body="package avalonos-docs is not installed\nheld_before_truncated=0\nheld_before_rc=1\nheld_before_reader_rc=0",
            after_body="package avalonos-docs is not installed\nheld_after_truncated=0\nheld_after_rc=1\nheld_after_reader_rc=0",
        )
        checks_missing = proof.evaluate_upgraded_040_upgrade(ev_missing_040, 0)
        self.assertFalse(checks_missing["held-back avalonos-docs installed at 0.4.0"])
        self.assertFalse(checks_missing["held-back avalonos-docs still 0.4.0"])
        self.assertFalse(all(checks_missing.values()))

        # Upgraded during CLI phase fails held-back check while before check stays true.
        ev_leaked_upg = self._make_upgrade_ev(
            after_body="avalonos-docs-0.4.5-2.fc44.noarch\nheld_after_truncated=0\nheld_after_rc=0\nheld_after_reader_rc=0",
        )
        checks_leaked = proof.evaluate_upgraded_040_upgrade(ev_leaked_upg, 0)
        self.assertTrue(checks_leaked["held-back avalonos-docs installed at 0.4.0"])
        self.assertFalse(checks_leaked["held-back avalonos-docs still 0.4.0"])

        # Fail closed on non-zero rpm rc, non-zero reader rc, truncation, missing markers,
        # malformed extra line, identical duplicate, different-version duplicate, prefix lookalike, or empty section
        # for BOTH held_pkg_before and held_pkg_after.
        for phase, prefix, check_key in (
            ("before", "held_before", "held-back avalonos-docs installed at 0.4.0"),
            ("after", "held_after", "held-back avalonos-docs still 0.4.0"),
        ):
            ok_meta = f"{prefix}_truncated=0\n{prefix}_rc=0\n{prefix}_reader_rc=0"
            bad_bodies = (
                f"avalonos-docs-0.4.0-1.fc44.noarch\n{prefix}_truncated=0\n{prefix}_rc=1\n{prefix}_reader_rc=0",
                f"avalonos-docs-0.4.0-1.fc44.noarch\n{prefix}_truncated=0\n{prefix}_rc=0\n{prefix}_reader_rc=1",
                f"avalonos-docs-0.4.0-1.fc44.noarch\n{prefix}_truncated=1\n{prefix}_rc=0\n{prefix}_reader_rc=0",
                f"avalonos-docs-0.4.0-1.fc44.noarch\n{prefix}_rc=0",
                f"avalonos-docs-0.4.0-1.fc44.noarch\n{prefix}_rc=0\n{prefix}_reader_rc=0",
                f"avalonos-docs-0.4.0-1.fc44.noarch\nerror: rpmdbNextIterator: skipping\n{ok_meta}",
                f"avalonos-docs-0.4.0-1.fc44.noarch\ngarbage-token\n{ok_meta}",
                f"avalonos-docs-0.4.0-1.fc44.noarch\navalonos-docs-0.4.0-1.fc44.noarch\n{ok_meta}",
                f"avalonos-docs-0.4.0-1.fc44.noarch\navalonos-docs-0.4.5-2.fc44.noarch\n{ok_meta}",
                f"avalonos-docs-extra-0.4.0-1.fc44.noarch\n{ok_meta}",
                f"{prefix}_rc=0\navalonos-docs-0.4.0-1.fc44.noarch\n{ok_meta}",
                "",
            )
            for bad_body in bad_bodies:
                kw = {"before_body": bad_body} if phase == "before" else {"after_body": bad_body}
                checks_bad = proof.evaluate_upgraded_040_upgrade(self._make_upgrade_ev(**kw), 0)
                self.assertFalse(checks_bad[check_key], f"{phase}: {bad_body!r}")
                self.assertFalse(all(checks_bad.values()), f"{phase}: {bad_body!r}")

    def test_evaluate_upgraded_040_evidence_post_run_held_pkg_true_and_false(self):
        shots = {stage: True for stage in proof.U040_SC_STAGE_PNGS}
        core_045 = [
            "avalonos-0.4.5-2.fc44.noarch",
            "avalonos-rs-0.4.5-2.fc44.x86_64",
            "avalonos-integrity-0.4.5-2.fc44.noarch",
        ]
        all_045 = core_045 + ["avalonos-docs-0.4.5-2.fc44.noarch"]

        # Default package upgraded to 0.4.5 passes.
        ev_ok = self._make_post_ev(rpm_lines=all_045)
        checks_ok = proof.evaluate_upgraded_040_evidence(ev_ok, True, shots)
        self.assertTrue(all(checks_ok.values()), checks_ok)
        self.assertTrue(checks_ok["upgraded avalonos 0.4.5 active"])
        self.assertTrue(checks_ok["held-back avalonos-docs upgraded to 0.4.5"])

        # Custom package upgraded to 0.4.5 passes.
        ev_custom = self._make_post_ev(rpm_lines=core_045 + ["avalonos-custom-0.4.5-2.fc44.noarch"])
        checks_custom = proof.evaluate_upgraded_040_evidence(ev_custom, True, shots, held_pkg="avalonos-custom")
        self.assertTrue(all(checks_custom.values()), checks_custom)
        self.assertTrue(checks_custom["held-back avalonos-custom upgraded to 0.4.5"])

        # Nonzero rpm rc, nonzero reader rc, truncation, or missing/duplicate metadata
        # must fail BOTH the core-package check and the held-back check even with plausible RPM output.
        for bad_meta in (
            ["avalonos_rpm_truncated=0", "avalonos_rpm_rc=1", "avalonos_rpm_reader_rc=0"],
            ["avalonos_rpm_truncated=0", "avalonos_rpm_rc=0", "avalonos_rpm_reader_rc=1"],
            ["avalonos_rpm_truncated=1", "avalonos_rpm_rc=0", "avalonos_rpm_reader_rc=0"],
            [],
            ["avalonos_rpm_rc=0", "avalonos_rpm_reader_rc=0"],
            ["avalonos_rpm_truncated=0", "avalonos_rpm_rc=0", "avalonos_rpm_rc=0", "avalonos_rpm_reader_rc=0"],
        ):
            checks_bad = proof.evaluate_upgraded_040_evidence(
                self._make_post_ev(rpm_lines=all_045, rpm_meta=bad_meta),
                True,
                shots,
            )
            self.assertFalse(checks_bad["upgraded avalonos 0.4.5 active"], bad_meta)
            self.assertFalse(checks_bad["held-back avalonos-docs upgraded to 0.4.5"], bad_meta)
            self.assertFalse(all(checks_bad.values()), bad_meta)

        # Malformed/error lines or unqueried packages in avalonos_rpm must fail BOTH core and held-back checks.
        for bad_section_lines in (
            all_045 + ["error: rpmdbNextIterator: skipping"],
            all_045 + ["garbage-line"],
            core_045 + ["package avalonos-docs is not installed"],
            core_045 + ["avalonos-docs-extra-0.4.5-2.fc44.noarch"],
            all_045 + ["avalonos-other-0.4.5-2.fc44.noarch"],
            all_045 + ["   "],
        ):
            checks_bad = proof.evaluate_upgraded_040_evidence(
                self._make_post_ev(rpm_lines=bad_section_lines),
                True,
                shots,
            )
            self.assertFalse(checks_bad["upgraded avalonos 0.4.5 active"], bad_section_lines)
            self.assertFalse(checks_bad["held-back avalonos-docs upgraded to 0.4.5"], bad_section_lines)
            self.assertFalse(all(checks_bad.values()), bad_section_lines)

        # Valid NEVRA lines where held-back package stays 0.4.0, is missing, has an identical duplicate,
        # or has two different versions: held-back check fails closed (core check remains true).
        for bad_held_rpms in (
            core_045 + ["avalonos-docs-0.4.0-1.fc44.noarch"],
            core_045,
            core_045 + ["avalonos-docs-0.4.5-2.fc44.noarch", "avalonos-docs-0.4.5-2.fc44.noarch"],
            core_045 + ["avalonos-docs-0.4.0-1.fc44.noarch", "avalonos-docs-0.4.5-2.fc44.noarch"],
        ):
            checks_bad = proof.evaluate_upgraded_040_evidence(
                self._make_post_ev(rpm_lines=bad_held_rpms),
                True,
                shots,
            )
            self.assertTrue(checks_bad["upgraded avalonos 0.4.5 active"], bad_held_rpms)
            self.assertFalse(checks_bad["held-back avalonos-docs upgraded to 0.4.5"], bad_held_rpms)
            self.assertFalse(all(checks_bad.values()), bad_held_rpms)

        # Identical duplicate of a core package also fails the core-package check.
        checks_dup_core = proof.evaluate_upgraded_040_evidence(
            self._make_post_ev(rpm_lines=[core_045[0]] + all_045),
            True,
            shots,
        )
        self.assertFalse(checks_dup_core["upgraded avalonos 0.4.5 active"])
        self.assertFalse(all(checks_dup_core.values()))

        # Existing checks are not relaxed: root_count=0 and post_root_rc=100 still fail.
        checks_zero = proof.evaluate_upgraded_040_evidence(
            self._make_post_ev(rpm_lines=all_045, root_count=0),
            True,
            shots,
        )
        self.assertFalse(checks_zero["root dnf5 check-update rc 0 or 100 with updates"])
        self.assertFalse(checks_zero["Software Center Updates count equals root count"])
        checks_pending = proof.evaluate_upgraded_040_evidence(
            self._make_post_ev(rpm_lines=all_045, post_root_rc=100),
            True,
            shots,
        )
        self.assertFalse(checks_pending["post-run root check-update 0 pending"])

        checks_cu_timeout = proof.evaluate_upgraded_040_evidence(
            ev_ok.replace("root_rc=100", "root_rc=124"),
            True,
            shots,
        )
        self.assertFalse(checks_cu_timeout["dnf5 check-update rc present and not timed out"])
        self.assertFalse(checks_cu_timeout["root dnf5 check-update rc 0 or 100 with updates"])
        checks_missing_repolist = proof.evaluate_upgraded_040_evidence(
            ev_ok.replace("repolist_rc=0", ""),
            True,
            shots,
        )
        self.assertFalse(checks_missing_repolist["dnf5 check-update rc present and not timed out"])
        self.assertTrue(checks_missing_repolist["root dnf5 check-update rc 0 or 100 with updates"])
        checks_post_timeout = proof.evaluate_upgraded_040_evidence(
            ev_ok.replace("post_root_rc=0", "post_root_rc=124"),
            True,
            shots,
        )
        self.assertFalse(checks_post_timeout["post-run dnf5 check-update rc present and not timed out"])
        self.assertFalse(checks_post_timeout["post-run root check-update 0 pending"])
        checks_post_repolist_timeout = proof.evaluate_upgraded_040_evidence(
            ev_ok.replace("post_repolist_rc=0", "post_repolist_rc=124"),
            True,
            shots,
        )
        self.assertFalse(checks_post_repolist_timeout["post-run dnf5 check-update rc present and not timed out"])
        self.assertTrue(checks_post_repolist_timeout["post-run root check-update 0 pending"])

    def test_has_rpm_pkg_version_rejects_malformed_and_identical_duplicates(self):
        self.assertTrue(proof._has_rpm_pkg_version(["avalonos-docs-0.4.5-2.fc44.noarch"], "avalonos-docs", "0.4.5", exclusive=True))
        self.assertFalse(proof._has_rpm_pkg_version(["avalonos-docs-0.4.5-2.fc44.noarch", "avalonos-docs-0.4.5-2.fc44.noarch"], "avalonos-docs", "0.4.5", exclusive=True))
        self.assertFalse(proof._has_rpm_pkg_version(["avalonos-docs-0.4.5-2.fc44.noarch", "avalonos-docs-0.4.5-2.fc44.noarch"], "avalonos-docs", "0.4.5", exclusive=False))
        self.assertFalse(proof._has_rpm_pkg_version(["avalonos-docs-0.4.5-2.fc44.noarch", "error: corrupt rpmdb"], "avalonos-docs", "0.4.5", exclusive=True))
        self.assertFalse(proof._has_rpm_pkg_version(["avalonos-docs-0.4.5-2.fc44.noarch", "error: corrupt rpmdb"], "avalonos-docs", "0.4.5", exclusive=False))
        self.assertFalse(proof._has_rpm_pkg_version(["avalonos-docs-0.4.5-2"], "avalonos-docs", "0.4.5", exclusive=True))

    def test_bounded_rpm_query_shell_captures_statuses_and_truncation(self):
        snippet = proof._build_bounded_rpm_query_shell(("avalonos-docs",), "held_before", cap=64)

        def run_stub(stub_body: str) -> str:
            script = "set -u\nrpm() {\n" + stub_body + "\n}\n" + snippet
            res = subprocess.run(["/bin/bash", "-c", script], text=True, capture_output=True, timeout=10)
            self.assertEqual(res.returncode, 0, res.stderr)
            return res.stdout

        # Valid output under cap -> parses cleanly.
        out_ok = run_stub("printf 'avalonos-docs-0.4.0-1.fc44.noarch\\n'; return 0")
        self.assertEqual(
            proof._parse_bounded_rpm_section(out_ok, "held_before", ("avalonos-docs",)),
            ["avalonos-docs-0.4.0-1.fc44.noarch"],
        )

        # Nonzero rpm exit with plausible output -> rejected.
        out_rc1 = run_stub("printf 'avalonos-docs-0.4.0-1.fc44.noarch\\n'; return 1")
        self.assertIn("held_before_rc=1", out_rc1)
        self.assertIn("held_before_reader_rc=0", out_rc1)
        self.assertIn("held_before_truncated=0", out_rc1)
        self.assertIsNone(proof._parse_bounded_rpm_section(out_rc1, "held_before", ("avalonos-docs",)))

        # Output exceeding cap (65 bytes > 64) -> marked truncated=1 and rejected.
        out_trunc = run_stub("printf '%065d' 0; return 0")
        self.assertIn("held_before_truncated=1", out_trunc)
        self.assertIsNone(proof._parse_bounded_rpm_section(out_trunc, "held_before", ("avalonos-docs",)))

        # Exact cap bytes (64 bytes == 64) -> not truncated.
        exact_line = "avalonos-docs-0.4.0-1.fc44.noarch"
        exact_snippet = proof._build_bounded_rpm_query_shell(("avalonos-docs",), "held_before", cap=len(exact_line) + 1)
        res_exact = subprocess.run(
            ["/bin/bash", "-c", f"set -u\nrpm() {{ printf '{exact_line}\\n'; return 0; }}\n{exact_snippet}"],
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(res_exact.returncode, 0, res_exact.stderr)
        self.assertIn("held_before_truncated=0", res_exact.stdout)
        self.assertEqual(
            proof._parse_bounded_rpm_section(res_exact.stdout, "held_before", ("avalonos-docs",)),
            [exact_line],
        )

    def test_main_and_make_proof_wire_avalonos_test_pkg_to_upgraded_040(self):
        captured: list[str | None] = []

        def fake_step_u040(*args, **kwargs):
            captured.append(kwargs.get("held_pkg"))
            return {"status": "PASS", "checks": {"ok": True}}

        fake_srv = mock.MagicMock()
        fake_srv.layout = "webroot"
        for extra_cli, expected_kw in (([], None), (["--avalonos-test-pkg", "avalonos-custom"], "avalonos-custom")):
            captured.clear()
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "out")
                with mock.patch.object(proof, "check_host_prereqs", return_value=("/c", "/v")), \
                     mock.patch.object(proof, "prepare_run_credentials", return_value=("pw", os.path.join(tmp, "run-seed.img"))), \
                     mock.patch.object(proof, "make_tls_server", return_value=fake_srv), \
                     mock.patch.object(proof, "step_install", return_value=(os.path.join(out, "disk.qcow2"), {"status": "PASS", "checks": {"ok": True}})), \
                     mock.patch.object(proof, "step_boot_and_check", return_value={"status": "PASS", "checks": {"ok": True}}), \
                     mock.patch.object(proof, "step_update_all", return_value={"status": "PASS", "checks": {"ok": True}}), \
                     mock.patch.object(proof, "step_prep_downgrade", return_value={"status": "PASS", "checks": {"ok": True}}), \
                     mock.patch.object(proof, "step_autoupdate_mode", return_value={"status": "PASS", "checks": {"ok": True}}), \
                     mock.patch.object(proof, "step_upgraded_040", side_effect=fake_step_u040), \
                     mock.patch.object(proof, "cleanup_qcow2_disks", return_value=[]), \
                     mock.patch.object(proof, "write_sha256sums"):
                    rc = proof.main(["--kit", tmp, "--repo-dir", tmp, "--out", out, "--upgraded-040", *extra_cli])
                self.assertEqual(rc, 0)
            self.assertEqual(captured, [expected_kw])

        written: dict[str, str] = {}

        def fake_run(argv, **kwargs):
            if argv and argv[0] == proof.DEBUGFS:
                req = argv[3]
                source = req.split(" ")[1]
                dest = req.split(" ")[2]
                written[dest] = Path(source).read_text(encoding="ascii")
                return subprocess.CompletedProcess(argv, 0, "Allocated inode: 12\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "tls"))
            Path(tmp, "tls", "ca.pem").write_text("-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n", encoding="ascii")
            with mock.patch.object(proof, "run_cmd", side_effect=fake_run):
                proof.make_proof(os.path.join(tmp, "proof.img"), tmp, u040_held_pkg="avalonos-custom")
        self.assertIn("'--exclude=avalonos-custom'", written["/u040-upgrade.sh"])
        self.assertIn("rpm -q -- 'avalonos-custom'", written["/u040-upgrade.sh"])
        self.assertIn("'avalonos-custom'", written["/u040-post.sh"])

    def test_held_old_version_default_unchanged_and_custom_010(self):
        # Default (and explicit 0.4.0) still passes only 0.4.0 held-back evidence.
        ev_040 = self._make_upgrade_ev()
        checks_default = proof.evaluate_upgraded_040_upgrade(ev_040, 0)
        checks_explicit = proof.evaluate_upgraded_040_upgrade(ev_040, 0, held_old_version="0.4.0")
        self.assertEqual(checks_explicit, checks_default)
        self.assertTrue(all(checks_default.values()), checks_default)
        self.assertTrue(checks_default["held-back avalonos-docs installed at 0.4.0"])
        self.assertTrue(checks_default["held-back avalonos-docs still 0.4.0"])
        self.assertTrue(checks_default["started on 0.4.0 avalonos packages"])
        self.assertTrue(checks_default["upgraded to 0.4.5 avalonos packages"])

        # 0.1.0 evidence does not satisfy the default 0.4.0 held-back checks.
        ev_010 = self._make_upgrade_ev(held_version="0.1.0")
        checks_010_as_040 = proof.evaluate_upgraded_040_upgrade(ev_010, 0)
        self.assertFalse(checks_010_as_040["held-back avalonos-docs installed at 0.4.0"])
        self.assertFalse(checks_010_as_040["held-back avalonos-docs still 0.4.0"])
        self.assertTrue(checks_010_as_040["started on 0.4.0 avalonos packages"])
        self.assertTrue(checks_010_as_040["upgraded to 0.4.5 avalonos packages"])
        self.assertFalse(all(checks_010_as_040.values()))

        # Custom 0.1.0 passes with 0.1.0 evidence and fails with 0.4.0 evidence.
        checks_010 = proof.evaluate_upgraded_040_upgrade(ev_010, 0, held_old_version="0.1.0")
        self.assertTrue(checks_010["held-back avalonos-docs installed at 0.1.0"])
        self.assertTrue(checks_010["held-back avalonos-docs still 0.1.0"])
        self.assertNotIn("held-back avalonos-docs installed at 0.4.0", checks_010)
        self.assertNotIn("held-back avalonos-docs still 0.4.0", checks_010)
        self.assertTrue(checks_010["started on 0.4.0 avalonos packages"])
        self.assertTrue(checks_010["upgraded to 0.4.5 avalonos packages"])
        self.assertTrue(all(checks_010.values()), checks_010)

        checks_040_as_010 = proof.evaluate_upgraded_040_upgrade(ev_040, 0, held_old_version="0.1.0")
        self.assertFalse(checks_040_as_010["held-back avalonos-docs installed at 0.1.0"])
        self.assertFalse(checks_040_as_010["held-back avalonos-docs still 0.1.0"])
        self.assertTrue(checks_040_as_010["started on 0.4.0 avalonos packages"])
        self.assertTrue(checks_040_as_010["upgraded to 0.4.5 avalonos packages"])
        self.assertFalse(all(checks_040_as_010.values()))

        # Core packages stay pinned: held 0.1.0 does not relax the 0.4.0 start or 0.4.5 upgrade.
        ev_core_before = ev_010.replace(
            "avalonos-0.4.0-1", "avalonos-0.1.0-1",
        ).replace(
            "avalonos-rs-0.4.0-1", "avalonos-rs-0.1.0-1",
        ).replace(
            "avalonos-integrity-0.4.0-1", "avalonos-integrity-0.1.0-1",
        )
        checks_core_before = proof.evaluate_upgraded_040_upgrade(ev_core_before, 0, held_old_version="0.1.0")
        self.assertFalse(checks_core_before["started on 0.4.0 avalonos packages"])
        self.assertTrue(checks_core_before["held-back avalonos-docs installed at 0.1.0"])
        self.assertFalse(all(checks_core_before.values()))

        checks_core_after = proof.evaluate_upgraded_040_upgrade(
            ev_010.replace("0.4.5-2", "0.1.0-1"), 0, held_old_version="0.1.0",
        )
        self.assertFalse(checks_core_after["upgraded to 0.4.5 avalonos packages"])
        self.assertTrue(checks_core_after["held-back avalonos-docs still 0.1.0"])
        self.assertFalse(all(checks_core_after.values()))

        # Package name and old version combine. 0.1.0 before, 0.4.5 after fails the still-check only.
        ev_lsp = self._make_upgrade_ev(pkg="avalonos-nvim-lsp", held_version="0.1.0")
        checks_lsp = proof.evaluate_upgraded_040_upgrade(
            ev_lsp, 0, held_pkg="avalonos-nvim-lsp", held_old_version="0.1.0",
        )
        self.assertTrue(checks_lsp["held-back avalonos-nvim-lsp installed at 0.1.0"])
        self.assertTrue(checks_lsp["held-back avalonos-nvim-lsp still 0.1.0"])
        self.assertTrue(all(checks_lsp.values()), checks_lsp)
        ev_lsp_leaked = self._make_upgrade_ev(
            pkg="avalonos-nvim-lsp",
            held_version="0.1.0",
            after_body=(
                "avalonos-nvim-lsp-0.4.5-2.fc44.noarch\n"
                "held_after_truncated=0\n"
                "held_after_rc=0\n"
                "held_after_reader_rc=0"
            ),
        )
        checks_lsp_leaked = proof.evaluate_upgraded_040_upgrade(
            ev_lsp_leaked, 0, held_pkg="avalonos-nvim-lsp", held_old_version="0.1.0",
        )
        self.assertTrue(checks_lsp_leaked["held-back avalonos-nvim-lsp installed at 0.1.0"])
        self.assertFalse(checks_lsp_leaked["held-back avalonos-nvim-lsp still 0.1.0"])
        self.assertTrue(checks_lsp_leaked["upgraded to 0.4.5 avalonos packages"])

    def test_invalid_u040_held_old_versions_rejected(self):
        empty = ("",)
        letters = ("abc", "0.4.0a", "v0.1.0", "0.1.0b1")
        shell_metachars = (
            "0.4.0;id",
            "0.1.0$(id)",
            "0.1.0`id`",
            "0.1.0|id",
            "0.1.0&&id",
            "0.1.0'id",
            '0.1.0"id',
            "0.1.0\nid",
            "0.1.0\rid",
            "9" * 31 + "\n",
            "0.1.0 ",
            " 0.1.0",
            "0.1.0;rm -rf /",
            "$(uname)",
            "`id`",
            "*",
            "?",
        )
        too_long = ("9" * 33, "1.2.3." + ("0" * 28), "0.1.0" + ("0" * 32))
        other_bad = ("1.2.3.4.5", "-0.4.0", "0..1", ".1.0", "1.", "1.2.", 1, True, ["0.1.0"])
        bad_versions = empty + letters + shell_metachars + too_long + other_bad

        for bad in bad_versions:
            with self.assertRaises(ValueError, msg=repr(bad)):
                proof.validate_u040_held_old_version(bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                proof.evaluate_upgraded_040_upgrade("", 0, held_old_version=bad)
            with mock.patch.object(proof, "step_install") as install:
                with self.assertRaises(ValueError, msg=repr(bad)):
                    proof.step_upgraded_040(
                        ("/c", "/v"), "/kit", "/out", 60, "qa", "pw", 2048, 10,
                        held_old_version=bad,
                    )
                install.assert_not_called()
            if isinstance(bad, str):
                with mock.patch.object(proof, "check_host_prereqs") as prereqs, \
                     mock.patch.object(proof, "log") as log_fn:
                    rc = proof.main(["--u040-held-old-version=" + bad])
                self.assertEqual(rc, 2, repr(bad))
                prereqs.assert_not_called()
                self.assertTrue(log_fn.called, repr(bad))
                self.assertIn("--u040-held-old-version", log_fn.call_args[0][0])

        self.assertEqual(proof.validate_u040_held_old_version(None), "0.4.0")
        self.assertEqual(proof.validate_u040_held_old_version(), "0.4.0")
        self.assertEqual(proof.validate_u040_held_old_version("0.1.0"), "0.1.0")
        self.assertEqual(proof.validate_u040_held_old_version("1"), "1")
        self.assertEqual(proof.validate_u040_held_old_version("1.2.3.4"), "1.2.3.4")
        self.assertEqual(proof.validate_u040_held_old_version("9" * 32), "9" * 32)

    def test_main_wires_u040_held_old_version(self):
        captured: list[tuple[str | None, str | None]] = []

        def fake_step_u040(*args, **kwargs):
            captured.append((kwargs.get("held_pkg"), kwargs.get("held_old_version")))
            return {"status": "PASS", "checks": {"ok": True}}

        fake_srv = mock.MagicMock()
        fake_srv.layout = "webroot"
        cases = (
            ([], None, "0.4.0"),
            (["--u040-held-old-version", "0.1.0"], None, "0.1.0"),
            (["--u040-held-old-version=1.2.3"], None, "1.2.3"),
            (
                ["--avalonos-test-pkg", "avalonos-nvim-lsp", "--u040-held-old-version", "0.1.0"],
                "avalonos-nvim-lsp",
                "0.1.0",
            ),
        )
        for extra_cli, expected_pkg, expected_ver in cases:
            captured.clear()
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "out")
                with mock.patch.object(proof, "check_host_prereqs", return_value=("/c", "/v")), \
                     mock.patch.object(proof, "prepare_run_credentials", return_value=("pw", os.path.join(tmp, "run-seed.img"))), \
                     mock.patch.object(proof, "make_tls_server", return_value=fake_srv), \
                     mock.patch.object(proof, "step_install", return_value=(os.path.join(out, "disk.qcow2"), {"status": "PASS", "checks": {"ok": True}})), \
                     mock.patch.object(proof, "step_boot_and_check", return_value={"status": "PASS", "checks": {"ok": True}}), \
                     mock.patch.object(proof, "step_update_all", return_value={"status": "PASS", "checks": {"ok": True}}), \
                     mock.patch.object(proof, "step_prep_downgrade", return_value={"status": "PASS", "checks": {"ok": True}}), \
                     mock.patch.object(proof, "step_autoupdate_mode", return_value={"status": "PASS", "checks": {"ok": True}}), \
                     mock.patch.object(proof, "step_upgraded_040", side_effect=fake_step_u040), \
                     mock.patch.object(proof, "cleanup_qcow2_disks", return_value=[]), \
                     mock.patch.object(proof, "write_sha256sums"):
                    rc = proof.main(["--kit", tmp, "--repo-dir", tmp, "--out", out, "--upgraded-040", *extra_cli])
                self.assertEqual(rc, 0, extra_cli)
            self.assertEqual(captured, [(expected_pkg, expected_ver)], extra_cli)

    def test_step_upgraded_040_threads_held_old_version_to_evaluator(self):
        calls: list[tuple[tuple, dict]] = []

        def fake_eval(*args, **kwargs):
            calls.append((args, kwargs))
            if len(calls) == 1:
                return {"wired": True}
            return {"wired": False}

        def run_step(held_pkg, held_old_version):
            calls.clear()
            with tempfile.TemporaryDirectory() as tmp:
                fake_vm = mock.MagicMock()
                fake_vm.wait_exit.return_value = 0
                with mock.patch.object(proof, "step_install", return_value=(os.path.join(tmp, "disk.qcow2"), {"status": "PASS", "checks": {}})), \
                     mock.patch.object(proof, "make_proof"), \
                     mock.patch.object(proof, "VM", return_value=fake_vm), \
                     mock.patch.object(proof.time, "sleep"), \
                     mock.patch.object(proof, "firstboot_tui"), \
                     mock.patch.object(proof, "vt2_login"), \
                     mock.patch.object(proof, "screen"), \
                     mock.patch.object(proof, "run_guest", return_value=(True, "")), \
                     mock.patch.object(proof, "sudo_auth_vt"), \
                     mock.patch.object(proof, "wait_done", return_value=(True, "")), \
                     mock.patch.object(proof, "read_proof", return_value="BEFORE"), \
                     mock.patch.object(proof, "read_proof_final", return_value="AFTER"), \
                     mock.patch.object(proof, "evaluate_upgraded_040_upgrade", side_effect=fake_eval):
                    kwargs = {}
                    if held_pkg is not None:
                        kwargs["held_pkg"] = held_pkg
                    if held_old_version is not None:
                        kwargs["held_old_version"] = held_old_version
                    res = proof.step_upgraded_040(
                        ("/c", "/v"), "/kit", tmp, 60, "qa", "pw", 2048, 10, **kwargs,
                    )
                self.assertEqual(res["status"], "FAIL")
            return list(calls)

        for held_pkg, old_ver, expected_pkg, expected_ver in (
            (None, None, "avalonos-docs", "0.4.0"),
            ("avalonos-nvim-lsp", "0.1.0", "avalonos-nvim-lsp", "0.1.0"),
        ):
            seen = run_step(held_pkg, old_ver)
            self.assertEqual(len(seen), 2, (held_pkg, old_ver, seen))
            for args, kwargs in seen:
                self.assertEqual(kwargs.get("held_pkg"), expected_pkg)
                self.assertEqual(kwargs.get("held_old_version"), expected_ver)
            self.assertEqual(seen[0][0][0], "BEFORE")
            self.assertEqual(seen[0][0][1], 0)
            self.assertEqual(seen[1][0][0], "AFTER")
            self.assertEqual(seen[1][0][1], 0)


class MarkerValidationTests(unittest.TestCase):
    @staticmethod
    def _extract_marker_arg(call, pos_index):
        for kw in call.keywords:
            if kw.arg == "marker":
                return kw.value
        if len(call.args) > pos_index:
            return call.args[pos_index]
        return None

    def test_every_marker_literal_in_proof_runner_passes_validation(self):
        src_path = Path(__file__).with_name("run-autoupdate-proof.py")
        tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))

        done_helpers = {
            "wait_done": 2,
            "run_guest": 3,
            "run_guest_pkexec": 3,
            "run_guest_sc_ui": 3,
        }
        base_helpers = {
            "wrap_guest_script": 1,
            "_build_pkexec_pty_invocation": 0,
            "build_guest_autoupdate_set_script": 0,
            "build_guest_updateall_plan_script": 0,
            "build_guest_updateall_apply_script": 0,
        }

        done_markers = set()
        base_markers = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            else:
                continue
            if func_name in done_helpers:
                arg = self._extract_marker_arg(node, done_helpers[func_name])
                self.assertIsNotNone(arg, "missing marker arg at L%d" % node.lineno)
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    done_markers.add(arg.value)
                elif (isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod)
                      and isinstance(arg.left, ast.Constant) and arg.left.value == "UPG_DIAG%d.done"):
                    done_markers.update("UPG_DIAG%d.done" % n for n in (1, 2))
                else:
                    self.assertTrue(
                        isinstance(arg, ast.Name) and arg.id == "marker",
                        "unexpected non-literal marker expression at L%d" % node.lineno,
                    )
            elif func_name in base_helpers:
                arg = self._extract_marker_arg(node, base_helpers[func_name])
                self.assertIsNotNone(arg, "missing marker arg at L%d" % node.lineno)
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    base_markers.add(arg.value)
                else:
                    self.assertTrue(
                        isinstance(arg, ast.Name) and arg.id == "marker",
                        "unexpected non-literal marker expression at L%d" % node.lineno,
                    )

        self.assertIn("SU_RUN_ALLDNF5.done", done_markers)
        self.assertIn("SU_RUN_ALLDNF5", base_markers)
        self.assertGreaterEqual(len(done_markers), 30)
        self.assertEqual({m[:-5] for m in done_markers}, base_markers)

        fake_vm = mock.MagicMock()
        fake_vm.alive.return_value = True

        for marker in sorted(done_markers):
            self.assertIsNotNone(proof.MARKER_DONE_RE.fullmatch(marker), marker)
            started = marker[:-5] + ".started"
            noprompt = marker[:-5] + ".noprompt"

            def fake_poll(_proof, name, _started=started, _marker=marker, _noprompt=noprompt):
                if name == _started:
                    return "STARTED\n"
                if name == _noprompt:
                    return "NO_PROMPT\n"
                if name == _marker:
                    return "rc=0\n"
                return None

            with mock.patch.object(proof, "poll_proof", side_effect=fake_poll), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "log"), \
                 mock.patch.object(proof.time, "sleep"):
                self.assertEqual(proof.wait_done(fake_vm, "disk", marker, 10), (True, ""), marker)
                self.assertEqual(proof.run_guest(fake_vm, "disk", "step.sh", marker, 10), (True, ""), marker)
                pk_res = proof.run_guest_pkexec(fake_vm, "disk", "step.sh", marker, 10)
                self.assertEqual(pk_res[:2], (True, ""), marker)
                sc_res = proof.run_guest_sc_ui(fake_vm, "disk", "step.sh", marker, 10, {})
                self.assertEqual(sc_res[:2], (True, ""), marker)
                self.assertIs(proof.credentials_locked(fake_vm), False, marker)

        for base in sorted(base_markers):
            self.assertIsNotNone(proof.MARKER_NAME_RE.fullmatch(base), base)
            wrapped = proof.wrap_guest_script("echo ok\n", base)
            self.assertIn("$P/%s.started" % base, wrapped)
            self.assertIn("$P/%s.done" % base, wrapped)
            pty_cmd = proof._build_pkexec_pty_invocation(
                base, "prompt_key", "rc_var", "REQ.json", "OUT.txt", "ERR.txt", "update-all-plan", 60
            )
            self.assertIn("$P/%s.waiting" % base, pty_cmd)
            set_script = proof.build_guest_autoupdate_set_script(base, "all", "prompt_key")
            self.assertIn("$P/%s.waiting" % base, set_script)

    def test_marker_validators_boundary_and_negative_cases(self):
        valid_bases = [
            "A",
            "A0",
            "SU_RUN_ALLDNF5",
            "A_0_9",
            "A" + "9" * 63,
        ]
        fake_vm = mock.MagicMock()
        fake_vm.alive.return_value = True

        for base in valid_bases:
            done_marker = base + ".done"
            self.assertIsNotNone(proof.MARKER_NAME_RE.fullmatch(base), base)
            self.assertIsNotNone(proof.MARKER_DONE_RE.fullmatch(done_marker), done_marker)
            started = base + ".started"

            def fake_poll(_proof, name, _started=started, _marker=done_marker):
                if name == _started:
                    return "STARTED\n"
                if name == _marker:
                    return "rc=0\n"
                return None

            with mock.patch.object(proof, "poll_proof", side_effect=fake_poll), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof.time, "sleep"):
                self.assertEqual(proof.wait_done(fake_vm, "disk", done_marker, 10), (True, ""), done_marker)
            self.assertIn("$P/%s.waiting" % base, proof.build_guest_autoupdate_set_script(base, "off", "prompt_key"))
            self.assertIn(
                "$P/%s.waiting" % base,
                proof._build_pkexec_pty_invocation(
                    base, "prompt_key", "rc_var", "REQ.json", "OUT.txt", "ERR.txt", "update-all", 60
                ),
            )

        invalid_done_markers = [
            "",
            ".done",
            "a.done",
            "su_run.done",
            "SU_run.done",
            "SU_RUN.DONE",
            "5SU.done",
            "0.done",
            "_SU.done",
            "A/B.done",
            "/A.done",
            "A\\B.done",
            "..done",
            "../A.done",
            "A..done",
            "A.B.done",
            "A.done\n",
            " A.done",
            "A .done",
            "SU_RUN_ALLDNF5",
            "SU_RUN_ALLDNF5.started",
            "SU_RUN_ALLDNF5.done.extra",
            "A" * 65 + ".done",
            "A;id.done",
            "A-B.done",
            None,
            123,
        ]
        for bad in invalid_done_markers:
            fake_vm.reset_mock()
            with self.assertRaises(ValueError, msg="wait_done accepted %r" % (bad,)):
                proof.wait_done(fake_vm, "disk", bad, 10)
            with self.assertRaises(ValueError, msg="run_guest accepted %r" % (bad,)):
                proof.run_guest(fake_vm, "disk", "step.sh", bad, 10)
            fake_vm.line.assert_not_called()
            with self.assertRaises(ValueError, msg="run_guest_pkexec accepted %r" % (bad,)):
                proof.run_guest_pkexec(fake_vm, "disk", "step.sh", bad, 10)
            with self.assertRaises(ValueError, msg="run_guest_sc_ui accepted %r" % (bad,)):
                proof.run_guest_sc_ui(fake_vm, "disk", "step.sh", bad, 10, {})

        invalid_base_markers = [
            "",
            "a",
            "su_run",
            "SU_run",
            "5SU",
            "_SU",
            "A/B",
            "/A",
            "..",
            "../A",
            "A.B",
            "A.done",
            "A\n",
            "A" * 65,
            "A;id",
            "A-B",
            None,
            123,
        ]
        for bad in invalid_base_markers:
            with self.assertRaises(ValueError, msg="_build_pkexec_pty_invocation accepted %r" % (bad,)):
                proof._build_pkexec_pty_invocation(
                    bad, "prompt_key", "rc_var", "REQ.json", "OUT.txt", "ERR.txt", "update-all", 60
                )
            with self.assertRaises(ValueError, msg="build_guest_autoupdate_set_script accepted %r" % (bad,)):
                proof.build_guest_autoupdate_set_script(bad, "off", "prompt_key")
            with self.assertRaises(ValueError, msg="wrap_guest_script accepted %r" % (bad,)):
                proof.wrap_guest_script("echo ok\n", bad)


class CredentialLockTests(unittest.TestCase):
    def test_wait_done_timeout_and_failed_script_lock_before_screenshot(self):
        vm = mock.Mock()
        vm.alive.return_value = True
        vm.credentials_locked = False

        def fail_screen(_vm):
            self.assertIs(proof.credentials_locked(_vm), True)
            raise RuntimeError("shot failed")

        with mock.patch.object(proof, "poll_proof", side_effect=lambda _p, name: "STARTED\n" if name.endswith(".started") else None), \
             mock.patch.object(proof.time, "monotonic", side_effect=[0, 0, 0, 0, 301]), \
             mock.patch.object(proof.time, "sleep"), \
             mock.patch.object(proof, "screen", side_effect=fail_screen):
            with self.assertRaisesRegex(RuntimeError, "shot failed"):
                proof.wait_done(vm, "disk", "UPG_PRE.done", 300)
        self.assertIs(proof.credentials_locked(vm), True)

        vm.credentials_locked = False
        with mock.patch.object(proof, "poll_proof", side_effect=lambda _p, name: "STARTED\n" if name.endswith(".started") else "rc=7\n"), \
             mock.patch.object(proof.time, "monotonic", return_value=0), \
             mock.patch.object(proof, "screen") as screen:
            self.assertEqual(
                proof.wait_done(vm, "disk", "UPG_PRE.done", 300),
                (False, "guest script failed (rc=7)"),
            )
        screen.assert_called_once()
        self.assertIs(proof.credentials_locked(vm), True)

    def test_password_entry_raises_before_any_key_when_locked(self):
        vm = mock.Mock()
        vm.credentials_locked = True
        message = proof.CREDENTIAL_LOCK_MESSAGE
        self.assertEqual(message, "credential entry refused: VT2 state unverified")
        for call in (
            lambda: proof.sudo_auth_vt(vm, "pw"),
            lambda: proof.VM.line_secret(vm, "pw"),
            lambda: proof.VM.type_text(vm, "pw", secret=True),
            lambda: proof.firstboot_tui(vm, "qa", "pw"),
            lambda: proof.vt2_login(vm, "qa", "pw"),
        ):
            with self.assertRaisesRegex(RuntimeError, message):
                call()
        vm.keys.assert_not_called()
        vm.line.assert_not_called()
        vm.line_secret.assert_not_called()
        vm.combo.assert_not_called()
        vm.type_text.assert_not_called()
        vm.ex.assert_not_called()

    def test_begin_post_check_skips_sudo_when_locked_and_types_when_unlocked(self):
        locked = mock.Mock()
        locked.credentials_locked = True
        with mock.patch.object(proof, "sudo_auth_vt") as sudo:
            err, started = proof.begin_post_check(
                locked, "pw", "sudo bash /mnt/aosproof/u040-post.sh", "upgraded-040 pre-check failed: timed out",
            )
        self.assertFalse(started)
        self.assertEqual(
            err,
            "upgraded-040 pre-check failed: timed out; post-check skipped: credentials locked",
        )
        sudo.assert_not_called()
        locked.line.assert_not_called()
        locked.keys.assert_not_called()

        open_vm = mock.Mock()
        open_vm.credentials_locked = False
        with mock.patch.object(proof, "sudo_auth_vt") as sudo:
            err, started = proof.begin_post_check(
                open_vm, "pw", "sudo bash /mnt/aosproof/updateall-collect.sh", "",
            )
        self.assertTrue(started)
        self.assertEqual(err, "")
        sudo.assert_called_once_with(open_vm, "pw")
        open_vm.line.assert_called_once_with("sudo bash /mnt/aosproof/updateall-collect.sh")
        with self.assertRaisesRegex(ValueError, "invalid post-check command"):
            proof.begin_post_check(open_vm, "pw", "sudo bash\n/mnt/aosproof/u040-post.sh", "")
        self.assertEqual(open_vm.line.call_count, 1)

    def test_pty_failures_and_mid_step_exception_lock_a_live_vm(self):
        exited = mock.Mock()
        exited.alive.return_value = False
        exited.credentials_locked = False
        with mock.patch.object(proof, "poll_proof", return_value=None), \
             mock.patch.object(proof.time, "monotonic", return_value=0), \
             mock.patch.object(proof.time, "sleep"), \
             mock.patch.object(proof, "screen"):
            ok, err, _shot, _seen = proof.run_guest_pkexec(exited, "disk", "step.sh", "UA_PLAN.done", 10)
        self.assertFalse(ok)
        self.assertIn("VM exited unexpectedly", err)
        self.assertIs(proof.credentials_locked(exited), True)
        exited.keys.assert_not_called()
        exited.line_secret.assert_not_called()

        raising = mock.Mock()
        raising.alive.return_value = True
        raising.credentials_locked = False
        raising.line.side_effect = RuntimeError("line failed")
        with mock.patch.object(proof.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "line failed"):
                proof.run_guest_pkexec(raising, "disk", "step.sh", "UA_PLAN.done", 10)
        self.assertIs(proof.credentials_locked(raising), True)

        stalled = mock.Mock()
        stalled.alive.return_value = True
        stalled.credentials_locked = False
        with mock.patch.object(proof, "poll_proof", return_value=None), \
             mock.patch.object(proof.time, "monotonic", side_effect=[0, 0, 121, 1000]), \
             mock.patch.object(proof.time, "sleep"), \
             mock.patch.object(proof, "screen"):
            ok, err, _shots = proof.run_guest_sc_ui(stalled, "disk", "step.sh", "UPG_SC.done", 30, {})
        self.assertFalse(ok)
        self.assertEqual(err, "guest script never started")
        self.assertIs(proof.credentials_locked(stalled), True)
        stalled.keys.assert_not_called()

        timed = mock.Mock()
        timed.alive.return_value = True
        timed.credentials_locked = False

        def poll_started(_path, name):
            if name.endswith(".started"):
                return "STARTED\n"
            return None

        with mock.patch.object(proof, "poll_proof", side_effect=poll_started), \
             mock.patch.object(proof.time, "monotonic", side_effect=[0, 0, 0, 0, 31, 1000]), \
             mock.patch.object(proof.time, "sleep"), \
             mock.patch.object(proof, "screen"):
            ok, err, _shots = proof.run_guest_sc_ui(timed, "disk", "step.sh", "UPG_SC.done", 30, {})
        self.assertFalse(ok)
        self.assertEqual(err, "timed out after 30s waiting for UPG_SC.done")
        self.assertIs(proof.credentials_locked(timed), True)

        with tempfile.TemporaryDirectory() as tmp:
            live = mock.Mock()
            live.alive.return_value = True
            live.credentials_locked = False
            with mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "VM", return_value=live), \
                 mock.patch.object(proof.time, "sleep"), \
                 mock.patch.object(proof, "vt2_login", side_effect=RuntimeError("boom-mid-step")), \
                 mock.patch.object(proof, "screen"):
                with self.assertRaisesRegex(RuntimeError, "boom-mid-step"):
                    proof.step_boot_and_check(
                        "autoupdate-uefi", ("/c", "/v"), os.path.join(tmp, "disk"), tmp, tmp,
                        "fresh", "qa", "pw", os.path.join(tmp, "proof.img"), 4096, 10,
                        first_boot=False,
                    )
            self.assertIs(proof.credentials_locked(live), True)
            live.stop.assert_called()

    def test_step_upgraded_040_pre_timeout_never_types_sudo(self):
        sudo_vms = []

        def fake_sudo(vm, _pw):
            if proof.credentials_locked(vm):
                raise AssertionError("sudo_auth_vt called while credentials are locked")
            sudo_vms.append(vm)

        def fake_run_guest(vm, _proof, _script, marker, timeout):
            if marker == "TLS.done":
                return True, ""
            if marker == "UPG_PRE.done":
                self.assertEqual(timeout, proof.U040_PRE_HOST_TIMEOUT)
                vm.credentials_locked = True
                return False, "timed out after %ds waiting for UPG_PRE.done" % timeout
            raise AssertionError("unexpected guest marker %s" % marker)

        def fake_wait(_vm, _proof, marker, _timeout):
            if marker == "UPG_UPGRADE.done":
                return True, ""
            raise AssertionError("unexpected wait %s" % marker)

        with tempfile.TemporaryDirectory() as tmp:
            vm_upg = mock.Mock(name="vm_upg")
            vm_sc = mock.Mock(name="vm_sc")
            vm_upg.wait_exit.return_value = 0
            vm_upg.alive.return_value = True
            vm_sc.alive.return_value = True
            vm_upg.credentials_locked = False
            vm_sc.credentials_locked = False
            with mock.patch.object(proof, "step_install", return_value=(os.path.join(tmp, "disk.qcow2"), {"status": "PASS", "checks": {}})), \
                 mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "VM", side_effect=[vm_upg, vm_sc]), \
                 mock.patch.object(proof.time, "sleep"), \
                 mock.patch.object(proof, "firstboot_tui"), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "write_proof_secret_files"), \
                 mock.patch.object(proof, "remove_proof_secret_files", return_value=[]), \
                 mock.patch.object(proof, "read_proof", return_value="BEFORE"), \
                 mock.patch.object(proof, "read_proof_final", return_value="AFTER"), \
                 mock.patch.object(proof, "evaluate_upgraded_040_upgrade", return_value={"upgrade": True}), \
                 mock.patch.object(proof, "run_guest", side_effect=fake_run_guest), \
                 mock.patch.object(proof, "run_guest_sc_ui", side_effect=AssertionError("sc ui must not run")), \
                 mock.patch.object(proof, "sudo_auth_vt", side_effect=fake_sudo), \
                 mock.patch.object(proof, "wait_done", side_effect=fake_wait):
                res = proof.step_upgraded_040(
                    ("/c", "/v"), "/kit", tmp, 60, "qa", "pw", 2048, 10,
                )
            self.assertEqual(res["status"], "FAIL")
            self.assertIn(
                "timed out after %ds waiting for UPG_PRE.done" % proof.U040_PRE_HOST_TIMEOUT,
                res.get("error", ""),
            )
            self.assertIn("post-check skipped: credentials locked", res.get("error", ""))
            self.assertEqual(sudo_vms, [vm_upg, vm_upg])
            self.assertIs(proof.credentials_locked(vm_sc), True)
            vm_sc.powerdown.assert_called()
            vm_sc.line.assert_not_called()
            vm_sc.keys.assert_not_called()
            vm_sc.line_secret.assert_not_called()

    def test_u040_pre_script_records_rc_and_fails_closed_on_timeout(self):
        stubs = (
            "timeout() { shift; \"$@\"; }\n"
            "dnf5() {\n"
            "  if [ \"$1\" = \"-q\" ] && [ \"$2\" = \"repolist\" ]; then\n"
            "    printf 'repo id repo name\\n'\n"
            "    return 0\n"
            "  fi\n"
            "  if [ \"$1\" = \"-q\" ] && [ \"$2\" = \"check-update\" ]; then\n"
            "    printf 'bash.x86_64 5.2-1 fedora\\n'\n"
            "    printf 'still waiting on metadata\\n' >&2\n"
            "    return \"${U040_DNF_RC:-100}\"\n"
            "  fi\n"
            "  return 99\n"
            "}\n"
        )
        script = proof.wrap_guest_script(proof.build_guest_u040_pre_script(), "UPG_PRE")
        for rc, expect in ((100, 0), (124, 124)):
            with tempfile.TemporaryDirectory() as temp:
                text = stubs + ("U040_DNF_RC=%d\n" % rc) + script
                text = text.replace("P=/mnt/aosproof", "P=" + temp)
                text = text.replace("/usr/bin/timeout", "timeout")
                text = text.replace("/usr/bin/dnf5", "dnf5")
                text = text.replace("sync || rc=1", ":")
                text = text.replace('sync -f "$P" || rc=1', ":")
                res = subprocess.run(["/bin/bash"], input=text, text=True, capture_output=True, timeout=20)
                self.assertEqual(res.returncode, expect, res.stderr)
                self.assertEqual(Path(temp, "UPG_PRE.done").read_text(encoding="utf-8"), "rc=%d\n" % expect)
                counts = Path(temp, "UPG_PRE_COUNTS.txt").read_text(encoding="utf-8")
                self.assertIn("root_rc=%d\n" % rc, counts)
                self.assertIn("root_count=1\n", counts)
                self.assertIn("repolist_rc=0\n", counts)
                self.assertNotIn("user_rc=", counts)
                evidence = Path(temp, "UPG_PRE.txt").read_text(encoding="utf-8")
                self.assertIn("still waiting on metadata", evidence)
                self.assertIn("=== SECTION: repolist_enabled ===", evidence)
                self.assertIn("=== SECTION: root_cu_stderr ===", evidence)
                self.assertNotIn("=== SECTION: user_cu_stderr ===", evidence)

        closed = proof._u040_rc_fail_closed("root_rc")
        missing = subprocess.run(
            ["/bin/bash"], input="set -u\nroot_rc=\n" + closed, text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(missing.returncode, 1, missing.stderr)
        timed = subprocess.run(
            ["/bin/bash"], input="set -u\nroot_rc=124\n" + closed, text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(timed.returncode, 124, timed.stderr)
        ok = subprocess.run(
            ["/bin/bash"], input="set -u\nroot_rc=100\n" + closed + "exit 0\n", text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)

    def test_credential_call_sites_are_audited(self):
        src_path = Path(__file__).with_name("run-autoupdate-proof.py")
        source = src_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(src_path))

        class Finder(ast.NodeVisitor):
            def __init__(self):
                self.stack = []
                self.sudo = collections.Counter()
                self.secret = collections.Counter()
                self.post_commands = []

            def visit_FunctionDef(self, node):
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_ClassDef(self, node):
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_Call(self, node):
                func = node.func
                if isinstance(func, ast.Name):
                    name = func.id
                elif isinstance(func, ast.Attribute):
                    name = func.attr
                else:
                    name = None
                owner = self.stack[-1] if self.stack else "<module>"
                if name == "sudo_auth_vt":
                    self.sudo[owner] += 1
                if name == "line_secret":
                    self.secret[owner] += 1
                if name == "begin_post_check":
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            self.post_commands.append(arg.value)
                self.generic_visit(node)

        found = Finder()
        found.visit(tree)
        self.assertEqual(dict(found.sudo), {
            "vt2_login": 1,
            "begin_post_check": 1,
            "step_update_all": 3,
            "step_prep_downgrade": 2,
            "step_autoupdate_mode": 3,
            "step_upgraded_040": 3,
            "step_stock_units": 5,
            "step_autoupdate_avalonos_repo": 3,
        })
        self.assertEqual(sum(found.sudo.values()), 21)
        self.assertEqual(dict(found.secret), {
            "sudo_auth_vt": 1,
            "vt2_login": 1,
            "step_autoupdate_mode": 1,
        })
        commands = (
            "sudo bash /mnt/aosproof/u040-post.sh",
            "sudo bash /mnt/aosproof/updateall-collect.sh",
            "sudo bash /mnt/aosproof/su-collect.sh",
            "sudo bash /mnt/aosproof/ar-collect.sh",
        )
        self.assertEqual(sorted(found.post_commands), sorted(commands))
        for command in commands:
            self.assertEqual(source.count(command), 1, command)

        def refuse_before(func, *later):
            body = inspect.getsource(func)
            refuse_at = body.index("refuse_locked_credentials")
            for needle in later:
                self.assertLess(refuse_at, body.index(needle), "%s before %s" % (func.__name__, needle))

        refuse_before(proof.sudo_auth_vt, "vm.line", "vm.line_secret")
        refuse_before(proof.VM.line_secret, "self.line")
        refuse_before(proof.VM.type_text, "validate_typeable", "self.keys")
        refuse_before(proof.firstboot_tui, "vm.combo", "vm.type_text")
        refuse_before(proof.vt2_login, "vm.combo", "vm.line_secret", "sudo_auth_vt")


class U040Diag045gAndOption2Tests(unittest.TestCase):
    """diag-045g / Option 2: drop non-root CLI parity and require update-list polkit verification."""

    def test_u040_pre_and_post_drop_non_root_cli_and_keep_root_bounds(self):
        pre = proof.build_guest_u040_pre_script()
        post = proof.build_guest_u040_post_script()
        for script in (pre, post):
            self.assertNotIn("runuser", script)
            self.assertNotIn("UPG_USER_CU", script)
            self.assertNotIn("UPG_POST_USER_CU", script)
            self.assertNotIn("user_toml_hits", script)
            self.assertNotIn("user_diff_rc", script)
            self.assertIn("/usr/bin/dnf5 -q repolist --enabled", script)
            self.assertIn("/usr/bin/dnf5 -q check-update", script)
        self.assertIn("for pwf in UPG_LIST.pw UPG_PLAN.pw UPG_APPLY.pw UPG_LIST_POST.pw; do", pre)
        self.assertIn('rm -f "$P/UPG_LIST.pw" "$P/UPG_PLAN.pw" "$P/UPG_APPLY.pw" "$P/UPG_LIST_POST.pw"', post)

    def test_u040_pw_files_include_upg_list_and_secret_helpers_handle_all_four(self):
        self.assertEqual(proof.U040_PW_FILES, ("UPG_LIST.pw", "UPG_PLAN.pw", "UPG_APPLY.pw", "UPG_LIST_POST.pw"))
        calls = []

        def fake_run_cmd(argv, **kwargs):
            calls.append(argv)
            cmd = argv[argv.index("-R") + 1]
            if cmd.startswith("write "):
                return subprocess.CompletedProcess(argv, 0, stdout="Allocated inode: 42\n", stderr="")
            if cmd.startswith("set_inode_field "):
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
            if cmd.startswith("stat "):
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="File not found by ext2_lookup\n")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "proof.img")
            Path(img).write_bytes(b"")
            with mock.patch.object(proof, "run_cmd", side_effect=fake_run_cmd):
                proof.write_proof_secret_files(img, "UnitTestPw!99", proof.U040_PW_FILES)
                failures = proof.remove_proof_secret_files(img, proof.U040_PW_FILES)
        self.assertEqual(failures, [])
        written = [a[a.index("-R") + 1] for a in calls if a[a.index("-R") + 1].startswith("write ")]
        self.assertEqual(len(written), 4)
        for name in proof.U040_PW_FILES:
            self.assertTrue(any(w.endswith("/" + name) for w in written), written)

    def test_h1_upgraded_updates_proof_drops_non_root_cli_and_passes_bash_n(self):
        script_path = Path(__file__).with_name("h1-upgraded-updates-proof.sh")
        text = script_path.read_text(encoding="utf-8")
        self.assertNotIn("runuser", text)
        self.assertIn("org.avalonos.softwarecenter.update-list", text)
        self.assertIn("auth_admin_keep", text)
        self.assertIn("/usr/libexec/avalonos/sc-update-list list-updates", text)
        res = subprocess.run(["/bin/bash", "-n", str(script_path)], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_sc_ui_extract_polkit_segment_never_hides_earlier_banner_in_alt_screen(self):
        ns: dict[str, object] = {}
        exec(compile(proof.build_guest_sc_ui_pty_driver(), "sc-ui-pty-driver.py", "exec"), ns)
        extract = ns["extract_polkit_segment"]
        check = ns["check_prompt"]
        action = proof.UPDATELIST_POLKIT_ACTION

        # Smuggled foreign banner before second EnterAlternateScreen.
        smuggled = (
            b"\x1b[?1049h==== AUTHENTICATING FOR org.evil.action ====\r\n"
            b"\x1b[?1049h==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
            b"Password: "
        )
        self.assertEqual(check(extract(smuggled, in_alt=True), action), "wrong_action")

        # High 1: foreign banner before LeaveAlternateScreen (\x1b[?1049l) followed by clean expected banner + Password:.
        for payload in (
            (
                b"\x1b[?1049h==== AUTHENTICATING FOR org.evil.action ====\r\n"
                b"\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
                b"Password: "
            ),
            (
                b"==== AUTHENTICATING FOR org.evil.action ====\r\n"
                b"\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
                b"Password: "
            ),
            (
                b"\x1b[?1049h\x1b[2J\x1b[1;1H\xe2\x94\x8cChecking...\xe2\x94\x90"
                b"==== AUTHENTICATING FOR org.evil.action ====\r\n"
                b"\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
                b"Password: "
            ),
            # Malformed banner without ==== before LeaveAlternateScreen.
            (
                b"\x1b[?1049hAUTHENTICATING FOR org.evil.action\r\n"
                b"\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
                b"Password: "
            ),
            # Malformed ANSI-split banner before LeaveAlternateScreen.
            (
                b"\x1b[?1049h==\x1b[0m== AUTHENTICATING FOR org.evil.action ====\r\n"
                b"\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
                b"Password: "
            ),
            # Duplicate expected banner across LeaveAlternateScreen.
            (
                b"==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
                b"\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
                b"Password: "
            ),
            # Screen transition between banner and Password:.
            (
                b"\x1b[?1049h==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
                b"\x1b[?1049lPassword: "
            ),
        ):
            self.assertEqual(check(extract(payload, in_alt=False), action), "wrong_action", repr(payload))

        # High 1 fragmented reads across LeaveAlternateScreen.
        frag_buf = bytearray()
        frag_buf.extend(b"\x1b[?1049h==== AUTH")
        self.assertEqual(check(extract(bytes(frag_buf), in_alt=True), action), "pending")
        frag_buf.extend(b"ENTICATING FOR org.evil.action ====\r\n")
        self.assertEqual(check(extract(bytes(frag_buf), in_alt=True), action), "wrong_action")
        frag_buf.extend(b"\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\nPassword: ")
        self.assertEqual(check(extract(bytes(frag_buf), in_alt=False), action), "wrong_action")

        # High 1 injected exit / foreign banner during screenshot hold before second check.
        base_ready = (
            b"\x1b[?1049h\x1b[2J\x1b[1;1H\xe2\x94\x8cChecking...\xe2\x94\x90"
            b"\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
            b"Password: "
        )
        self.assertEqual(check(extract(base_ready, in_alt=False), action), "ready")
        for injected, in_alt_after in (
            (b"\x1b[?1049l", False),
            (b"\x1b[?1049h", True),
            (b"\r\n\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\nPassword: ", False),
            (b"\r\n\x1b[?1049l==== AUTHENTICATING FOR org.evil.action ====\r\nPassword: ", False),
            (b"\r\n==== AUTHENTICATION CANCELED ====\r\n\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\nPassword: ", False),
        ):
            combined = base_ready + injected
            self.assertNotEqual(check(extract(combined, in_alt=in_alt_after), action), "ready", repr(injected))

        # Legitimate prompts (in-alt-screen and post-LeaveAlternateScreen) remain ready.
        clean_alt = (
            b"\x1b[?1049h\x1b[2J\x1b[1;1H\xe2\x94\x8cChecking...\xe2\x94\x90"
            b"==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
            b"Authenticating as: qa\r\n"
            b"Password: "
        )
        self.assertEqual(check(extract(clean_alt, in_alt=True), action), "ready")
        clean_leave = (
            b"\x1b[?1049h\x1b[2J\x1b[1;1H\xe2\x94\x8cChecking...\xe2\x94\x90"
            b"\x1b[?1049l\x1b[?25h==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\r\n"
            b"Authenticating as: qa\r\n"
            b"Password: "
        )
        self.assertEqual(check(extract(clean_leave, in_alt=False), action), "ready")
        tui_only = b"\x1b[?1049h\x1b[2J\x1b[1;1H\xe2\x94\x8cChecking...\xe2\x94\x90"
        self.assertEqual(check(extract(tui_only, in_alt=True), action), "pending")

    def test_sc_ui_pty_driver_rejects_smuggled_banner_before_leave_alt_and_during_hold(self):
        secret = "FakeSmugglePw!77"
        fake_smuggle_src = (
            "#!/usr/bin/env python3\n"
            "import sys, time\n"
            "mode = sys.argv[1]\n"
            "if mode == 'single':\n"
            "    sys.stdout.write(\n"
            "        '\\x1b[?1049h==== AUTHENTICATING FOR org.evil.action ====\\r\\n'\n"
            "        '\\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\\r\\n'\n"
            "        'Password: '\n"
            "    )\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(5)\n"
            "elif mode == 'fragmented':\n"
            "    sys.stdout.write('\\x1b[?1049h==== AUTH')\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(0.05)\n"
            "    sys.stdout.write(\n"
            "        'ENTICATING FOR org.evil.action ====\\r\\n'\n"
            "        '\\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\\r\\n'\n"
            "        'Password: '\n"
            "    )\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(5)\n"
            "elif mode == 'hold-inject-clean':\n"
            "    sys.stdout.write(\n"
            "        '\\x1b[?1049h\\x1b[2J\\x1b[?1049l'\n"
            "        '==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\\r\\n'\n"
            "        'Password: '\n"
            "    )\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(0.25)\n"
            "    sys.stdout.write(\n"
            "        '\\r\\n\\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\\r\\n'\n"
            "        'Password: '\n"
            "    )\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(5)\n"
            "elif mode == 'hold-inject':\n"
            "    sys.stdout.write(\n"
            "        '\\x1b[?1049h\\x1b[2J\\x1b[?1049l'\n"
            "        '==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\\r\\n'\n"
            "        'Password: '\n"
            "    )\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(0.25)\n"
            "    sys.stdout.write(\n"
            "        '\\r\\n\\x1b[?1049l==== AUTHENTICATING FOR org.evil.action ====\\r\\n'\n"
            "        '\\x1b[?1049l==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\\r\\n'\n"
            "        'Password: '\n"
            "    )\n"
            "    sys.stdout.flush()\n"
            "    time.sleep(5)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            driver = tdir / "sc-ui-pty-driver.py"
            driver.write_text(proof.build_guest_sc_ui_pty_driver(), encoding="ascii")
            fake_app = tdir / "fake-smuggle.py"
            fake_app.write_text(fake_smuggle_src, encoding="ascii")
            os.chmod(fake_app, 0o755)
            all_pws = tuple(tdir / name for name in proof.U040_PW_FILES)
            res_file = tdir / "res.json"
            scr_file = tdir / "screens.txt"
            tr_file = tdir / "transcript.txt"
            stage_file = tdir / "stage"

            for mode, expect_state, use_ack in (
                ("single", "wrong_action", False),
                ("fragmented", "wrong_action", False),
                ("hold-inject", "prompt_lost", True),
                ("hold-inject-clean", "prompt_lost", True),
            ):
                for p in all_pws:
                    p.write_text(secret + "\n", encoding="utf-8")
                    os.chmod(p, 0o600)
                cmd = [
                    "/usr/bin/python3", str(driver),
                    "--action-id", proof.UPDATEALL_POLKIT_ACTION,
                    "--list-action-id", proof.UPDATELIST_POLKIT_ACTION,
                    "--list-pw-file", str(tdir / "UPG_LIST.pw"),
                    "--list-post-pw-file", str(tdir / "UPG_LIST_POST.pw"),
                    "--plan-pw-file", str(tdir / "UPG_PLAN.pw"),
                    "--apply-pw-file", str(tdir / "UPG_APPLY.pw"),
                    "--stage-file", str(stage_file),
                    "--result-file", str(res_file),
                    "--screens-file", str(scr_file),
                    "--transcript-file", str(tr_file),
                    "--load-timeout", "5",
                    "--prompt-timeout", "5",
                    "--ack-timeout", "5",
                    "--apply-timeout", "5",
                ]
                if use_ack:
                    cmd.append("--wait-ack")
                cmd.extend(["--", "/usr/bin/python3", str(fake_app), mode])

                if use_ack:
                    proc_obj = subprocess.Popen(
                        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )
                    try:
                        wait_end = proof.time.monotonic() + 5.0
                        while proof.time.monotonic() < wait_end and not stage_file.exists():
                            proof.time.sleep(0.05)
                        self.assertTrue(stage_file.exists(), "stage file never written during hold-inject")
                        # Give fake_app time to inject LeaveAlternateScreen + foreign banner during screenshot hold.
                        proof.time.sleep(0.45)
                        assert proc_obj.stdin is not None
                        proc_obj.stdin.write("\n")
                        proc_obj.stdin.flush()
                        out_txt, err_txt = proc_obj.communicate(timeout=15)
                    finally:
                        if proc_obj.poll() is None:
                            proc_obj.kill()
                            proc_obj.wait(timeout=5)
                    rc = proc_obj.returncode
                else:
                    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
                    rc, out_txt, err_txt = cp.returncode, cp.stdout, cp.stderr

                self.assertNotEqual(rc, 0, mode)
                for p in all_pws:
                    self.assertFalse(p.exists(), f"{mode}: {p} leaked")
                res_obj = json.loads(res_file.read_text(encoding="utf-8"))
                self.assertEqual(res_obj["status"], "fail", mode)
                self.assertEqual(res_obj["list_prompt_state"], expect_state, f"{mode}: {res_obj}")
                for txt in (out_txt, err_txt, res_file.read_text(), scr_file.read_text(), tr_file.read_text()):
                    self.assertNotIn(secret, txt)

    def test_step_upgraded_040_sc_ui_failure_locks_credentials_and_cleans_all_four_pw_files(self):
        sudo_vms = []
        removed_calls = []
        retired_imgs = []

        def fake_sudo(vm, _pw):
            if proof.credentials_locked(vm):
                raise AssertionError("sudo_auth_vt called while credentials are locked")
            sudo_vms.append(vm)

        def fake_run_guest(vm, _proof, _script, marker, _timeout):
            if marker in ("TLS.done", "UPG_PRE.done"):
                return True, ""
            raise AssertionError("unexpected marker " + marker)

        def fake_wait(_vm, _proof, marker, _timeout):
            if marker == "UPG_UPGRADE.done":
                return True, ""
            raise AssertionError("unexpected wait " + marker)

        def fake_sc_ui(vm, _proof, _script, _marker, _timeout, stage_pngs):
            self.assertIn("polkit_list_post", stage_pngs)
            proof.lock_credentials(vm)
            return False, "guest script failed (rc=1)", {k: False for k in stage_pngs}

        def fake_remove(img, names=proof.UPDATEALL_PW_FILES):
            removed_calls.append((img, names))
            return []

        def fake_retire(img):
            retired_imgs.append(img)
            return ""

        with tempfile.TemporaryDirectory() as tmp:
            vm_upg = mock.Mock(name="vm_upg")
            vm_sc = mock.Mock(name="vm_sc")
            vm_upg.wait_exit.return_value = 0
            vm_upg.alive.return_value = True
            vm_sc.alive.return_value = True
            vm_upg.credentials_locked = False
            vm_sc.credentials_locked = False
            with mock.patch.object(proof, "step_install", return_value=(os.path.join(tmp, "disk.qcow2"), {"status": "PASS", "checks": {}})), \
                 mock.patch.object(proof, "make_proof"), \
                 mock.patch.object(proof, "VM", side_effect=[vm_upg, vm_sc]), \
                 mock.patch.object(proof.time, "sleep"), \
                 mock.patch.object(proof, "firstboot_tui"), \
                 mock.patch.object(proof, "vt2_login"), \
                 mock.patch.object(proof, "screen"), \
                 mock.patch.object(proof, "write_proof_secret_files") as write_pw, \
                 mock.patch.object(proof, "remove_proof_secret_files", side_effect=fake_remove), \
                 mock.patch.object(proof, "retire_proof_image", side_effect=fake_retire), \
                 mock.patch.object(proof, "read_proof", return_value="BEFORE"), \
                 mock.patch.object(proof, "read_proof_final", return_value=""), \
                 mock.patch.object(proof, "evaluate_upgraded_040_upgrade", return_value={"upgrade": True}), \
                 mock.patch.object(proof, "run_guest", side_effect=fake_run_guest), \
                 mock.patch.object(proof, "run_guest_sc_ui", side_effect=fake_sc_ui), \
                 mock.patch.object(proof, "sudo_auth_vt", side_effect=fake_sudo), \
                 mock.patch.object(proof, "wait_done", side_effect=fake_wait):
                res = proof.step_upgraded_040(
                    ("/c", "/v"), "/kit", tmp, 60, "qa", "pw", 2048, 10,
                )
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("Software Center UI run failed: guest script failed (rc=1)", res.get("error", ""))
            self.assertIn("post-check skipped: credentials locked", res.get("error", ""))
            self.assertIs(proof.credentials_locked(vm_sc), True)
            self.assertEqual(sudo_vms, [vm_upg, vm_upg])
            vm_sc.line.assert_not_called()
            vm_sc.keys.assert_not_called()
            vm_sc.line_secret.assert_not_called()
            vm_sc.powerdown.assert_called()
            write_pw.assert_called_once()
            self.assertEqual(write_pw.call_args[0][2], proof.U040_PW_FILES)
            self.assertEqual(len(removed_calls), 1)
            self.assertEqual(removed_calls[0][1], proof.U040_PW_FILES)
            self.assertEqual(len(retired_imgs), 2)

    def test_sc_ui_bounded_transcript_buffer_exact_and_overflow(self):
        ns: dict[str, object] = {}
        exec(compile(proof.build_guest_sc_ui_pty_driver(), "sc-ui-pty-driver.py", "exec"), ns)
        buf_cls = ns["BoundedTranscriptBuffer"]
        cap = ns["MAX_TRANSCRIPT_BYTES"]
        self.assertEqual(cap, 65536)

        with self.assertRaises(ValueError):
            buf_cls(0)
        with self.assertRaises(ValueError):
            buf_cls(-1)

        # Filling to exact limit across multiple chunks does not overflow.
        b = buf_cls(cap)
        self.assertFalse(b.overflowed)
        self.assertFalse(bool(b))
        self.assertFalse(b.append(b"a" * 32768))
        self.assertFalse(b.append(b"b" * 32768))
        self.assertEqual(len(b), cap)
        self.assertFalse(b.overflowed)
        self.assertTrue(bool(b))
        # Empty append at exact limit does not flip overflowed.
        self.assertFalse(b.append(b""))
        self.assertFalse(b.overflowed)
        # Crossing limit by 1 byte sets overflowed without growing past cap.
        self.assertTrue(b.append(b"x"))
        self.assertTrue(b.overflowed)
        self.assertEqual(len(b), cap)
        self.assertEqual(b.raw_bytes(), (b"a" * 32768) + (b"b" * 32768))
        # Overflow flag remains sticky on later empty or non-empty appends.
        self.assertTrue(b.append(b""))
        self.assertTrue(b.overflowed)
        self.assertTrue(b.append(b"y"))
        self.assertTrue(b.overflowed)
        self.assertEqual(len(b), cap)

        # Crossing limit in a single chunk starting below limit copies prefix up to cap and sets overflowed.
        b2 = buf_cls(cap)
        self.assertFalse(b2.append(b"c" * (cap - 10)))
        self.assertTrue(b2.append(b"d" * 25))
        self.assertTrue(b2.overflowed)
        self.assertEqual(len(b2), cap)
        self.assertEqual(b2.raw_bytes()[-10:], b"d" * 10)

    def test_sc_ui_pty_driver_transcript_overflow_fails_closed_all_paths(self):
        pw_map = {
            "UPG_LIST.pw": "FakeListPw!11",
            "UPG_PLAN.pw": "FakePlanPw!22",
            "UPG_APPLY.pw": "FakeApplyPw!33",
            "UPG_LIST_POST.pw": "FakePostPw!44",
        }
        fake_overflow_tui_src = r'''#!/usr/bin/env python3
import os, select, sys, termios, time, tty

CAP = 65536
mode = sys.argv[1]
stage_path = sys.argv[2]
rx_log_path = sys.argv[3]
pw_list, pw_plan, pw_apply, pw_post = sys.argv[4:8]

fd = sys.stdin.fileno()
old = termios.tcgetattr(fd)
rx_chunks = []

def write_raw(data: bytes) -> None:
    view = memoryview(data)
    off = 0
    while off < len(view):
        n = os.write(1, view[off:])
        if n <= 0:
            raise OSError("short write")
        off += n

def draw_bytes(lines) -> bytes:
    out = ["\x1b[?1049h\x1b[2J"]
    for i, ln in enumerate(lines, 1):
        out.append("\x1b[%d;1H%s" % (i, ln))
    return "".join(out).encode("utf-8")

def draw(lines) -> int:
    data = draw_bytes(lines)
    write_raw(data)
    return len(data)

def read_line_raw(timeout: float = 5.0) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = min(0.1, max(0.0, deadline - time.monotonic()))
        r, _, _ = select.select([fd], [], [], rem)
        if fd in r:
            ch = os.read(fd, 4096)
            if not ch:
                break
            rx_chunks.append(ch)
            buf.extend(ch)
            if b"\n" in buf or b"\r" in buf:
                break
    return bytes(buf).split(b"\n", 1)[0].rstrip(b"\r")

def read_key_raw(timeout: float = 5.0) -> bytes:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = min(0.1, max(0.0, deadline - time.monotonic()))
        r, _, _ = select.select([fd], [], [], rem)
        if fd in r:
            ch = os.read(fd, 1)
            if ch:
                rx_chunks.append(ch)
                return ch
    return b""

def drain_stdin_briefly(duration: float = 0.4) -> None:
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        rem = min(0.05, max(0.0, deadline - time.monotonic()))
        r, _, _ = select.select([fd], [], [], rem)
        if fd in r:
            try:
                ch = os.read(fd, 4096)
            except OSError:
                break
            if not ch:
                break
            rx_chunks.append(ch)

def wait_stage_marker(expected_stage: str, timeout: float = 5.0) -> bool:
    want = "STAGE:" + expected_stage + "\n"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(stage_path, "r", encoding="utf-8") as fh:
                if fh.read() == want:
                    return True
        except OSError:
            pass
        time.sleep(0.02)
    return False

def exact_prompt_payload(target_len: int, action: str, trailing_spaces: int = 16) -> bytes:
    head = b"\x1b[?1049h\x1b[2J\x1b[1;1H"
    tail = (
        b"\x1b[?1049l==== AUTHENTICATING FOR "
        + action.encode("ascii")
        + b" ====\r\nPassword: "
        + (b" " * trailing_spaces)
    )
    pad_len = target_len - len(head) - len(tail)
    assert pad_len >= 0, (target_len, len(head), len(tail))
    line = b"TUI frame output " + (b"." * 45) + b"\r\n"
    full_lines, rem = divmod(pad_len, len(line))
    out = head + (line * full_lines) + (b"." * rem) + tail
    assert len(out) == target_len
    return out

def ask_clean(action: str) -> bytes:
    write_raw(
        b"\x1b[?1049l==== AUTHENTICATING FOR "
        + action.encode("ascii")
        + b" ====\r\nPassword: "
    )
    return read_line_raw()

def run_overflow_prompt(
    action: str,
    stage_name: str,
    variant: str,
    already_sent: int = 0,
) -> bytes | None:
    foreign = b"\r\n\x1b[?1049l==== AUTHENTICATING FOR org.evil.overflow ====\r\nPassword: "
    dup = b"\r\n\x1b[?1049l==== AUTHENTICATING FOR " + action.encode("ascii") + b" ====\r\nPassword: "
    if variant == "exact-ok":
        write_raw(exact_prompt_payload(CAP - already_sent, action))
        return read_line_raw()
    if variant == "before-foreign":
        write_raw(exact_prompt_payload(CAP - already_sent, action) + foreign)
        drain_stdin_briefly(0.5)
        return None
    if variant == "before-duplicate":
        write_raw(exact_prompt_payload(CAP - already_sent, action) + dup)
        drain_stdin_briefly(0.5)
        return None
    if variant in ("exact-hold-foreign", "exact-hold-duplicate"):
        write_raw(exact_prompt_payload(CAP - already_sent, action))
        if wait_stage_marker(stage_name):
            write_raw(foreign if variant.endswith("foreign") else dup)
        drain_stdin_briefly(0.5)
        return None
    if variant == "cross-hold-foreign":
        write_raw(exact_prompt_payload(CAP - already_sent - 16, action))
        if wait_stage_marker(stage_name):
            write_raw((b" " * 16) + foreign)
        drain_stdin_briefly(0.5)
        return None
    raise ValueError("unknown variant: " + variant)

try:
    tty.setraw(fd)
    list_act = "org.avalonos.softwarecenter.update-list"
    all_act = "org.avalonos.softwarecenter.update-all"

    # Stage 1: UPG_LIST
    if mode.startswith("list-"):
        res = run_overflow_prompt(list_act, "polkit_list", mode[len("list-"):])
        if res is None:
            sys.exit(0)
        if res != pw_list.encode("utf-8"):
            sys.exit(9)
    else:
        draw(["AvalonOS Software Center", "Checking..."])
        if ask_clean(list_act) != pw_list.encode("utf-8"):
            sys.exit(9)

    draw(["AvalonOS Software Center", "[System]  Flatpak", "2 updates, 1 security, 0 selected", "Progress: 0%", "Updates loaded."])
    if read_key_raw() != b"U":
        sys.exit(10)

    # Stage 2: UPG_PLAN
    if mode.startswith("plan-"):
        res = run_overflow_prompt(all_act, "polkit_plan", mode[len("plan-"):])
        if res is None:
            sys.exit(0)
        if res != pw_plan.encode("utf-8"):
            sys.exit(11)
    else:
        if ask_clean(all_act) != pw_plan.encode("utf-8"):
            sys.exit(11)

    draw(["Review update all", "Update: 2 RPM packages, 0 Flatpaks", ">[Cancel]   [Update all]"])
    if read_key_raw() != b"\t":
        sys.exit(12)
    draw(["Review update all", "Update: 2 RPM packages, 0 Flatpaks", " [Cancel]  >[Update all]"])
    if read_key_raw() not in (b"\r", b"\n"):
        sys.exit(13)

    # Stage 5: UPG_APPLY
    if mode.startswith("apply-"):
        res = run_overflow_prompt(all_act, "polkit_apply", mode[len("apply-"):])
        if res is None:
            sys.exit(0)
        if res != pw_apply.encode("utf-8"):
            sys.exit(14)
    else:
        if ask_clean(all_act) != pw_apply.encode("utf-8"):
            sys.exit(14)

    draw(["Result", "Update complete", "RPM: updated 2, failed 0", "Flatpak: updated 0, failed 0"])
    if read_key_raw() not in (b"\r", b"\n"):
        sys.exit(15)

    # Stage 7: UPG_LIST_POST (via refresh 'r' or post-answer monitoring)
    if mode.startswith("post-"):
        pre_n = draw(["AvalonOS Software Center", "[System]  Flatpak", "2 updates, 1 security, 0 selected", "Updates loaded."])
        if read_key_raw() != b"r":
            sys.exit(16)
        if mode == "post-after-overflow-second-banner":
            if ask_clean(list_act) != pw_post.encode("utf-8"):
                sys.exit(19)
            write_raw(b"\r\n==== AUTHENTICATION COMPLETE ====\r\n")
            # Fill post_after_buf past MAX_TRANSCRIPT_BYTES and emit a second polkit banner.
            pad_line = b"Post-update TUI redraw " + (b"." * 39) + b"\r\n"
            write_raw(pad_line * ((CAP // len(pad_line)) + 2))
            write_raw(b"==== AUTHENTICATING FOR org.evil.second ====\r\nPassword: ")
            drain_stdin_briefly(0.5)
            sys.exit(0)
        res = run_overflow_prompt(list_act, "polkit_list_post", mode[len("post-"):], already_sent=pre_n)
        if res is None:
            sys.exit(0)
        if res != pw_post.encode("utf-8"):
            sys.exit(19)
        write_raw(b"\r\n==== AUTHENTICATION COMPLETE ====\r\n")
        draw(["AvalonOS Software Center", "[System]  Flatpak", "0 updates, 0 security, 0 selected", "Progress: 0%", "Updates loaded."])
    else:
        draw(["AvalonOS Software Center", "[System]  Flatpak", "2 updates, 1 security, 0 selected", "Updates loaded."])
        if read_key_raw() != b"r":
            sys.exit(16)
        draw(["AvalonOS Software Center", "[System]  Flatpak", "0 updates, 0 security, 0 selected", "Progress: 0%", "Updates loaded."])

    if read_key_raw() != b"q":
        sys.exit(17)
finally:
    try:
        with open(rx_log_path, "wb") as fh:
            fh.write(b"".join(rx_chunks))
    except OSError:
        pass
    try:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    except termios.error:
        pass
'''

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            driver = tdir / "sc-ui-pty-driver.py"
            driver.write_text(proof.build_guest_sc_ui_pty_driver(), encoding="ascii")
            fake_app = tdir / "fake-overflow-tui.py"
            fake_app.write_text(fake_overflow_tui_src, encoding="ascii")
            os.chmod(fake_app, 0o755)

            all_pws = tuple(tdir / name for name in proof.U040_PW_FILES)
            res_file = tdir / "res.json"
            scr_file = tdir / "screens.txt"
            tr_file = tdir / "transcript.txt"
            stage_file = tdir / "stage"
            rx_log = tdir / "rx.bin"

            def run_case(mode: str, *, use_ack: bool, hold_stage_name: str | None = None):
                for p in all_pws:
                    p.write_text(pw_map[p.name] + "\n", encoding="utf-8")
                    os.chmod(p, 0o600)
                if rx_log.exists():
                    rx_log.unlink()
                if stage_file.exists():
                    stage_file.unlink()
                cmd = [
                    "/usr/bin/python3", str(driver),
                    "--action-id", proof.UPDATEALL_POLKIT_ACTION,
                    "--list-action-id", proof.UPDATELIST_POLKIT_ACTION,
                    "--list-pw-file", str(tdir / "UPG_LIST.pw"),
                    "--list-post-pw-file", str(tdir / "UPG_LIST_POST.pw"),
                    "--plan-pw-file", str(tdir / "UPG_PLAN.pw"),
                    "--apply-pw-file", str(tdir / "UPG_APPLY.pw"),
                    "--stage-file", str(stage_file),
                    "--result-file", str(res_file),
                    "--screens-file", str(scr_file),
                    "--transcript-file", str(tr_file),
                    "--load-timeout", "10",
                    "--prompt-timeout", "10",
                    "--ack-timeout", "10",
                    "--apply-timeout", "10",
                ]
                if use_ack:
                    cmd.append("--wait-ack")
                cmd.extend([
                    "--", "/usr/bin/python3", str(fake_app), mode, str(stage_file), str(rx_log),
                    pw_map["UPG_LIST.pw"], pw_map["UPG_PLAN.pw"],
                    pw_map["UPG_APPLY.pw"], pw_map["UPG_LIST_POST.pw"],
                ])
                if not use_ack:
                    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
                    return cp.returncode, cp.stdout, cp.stderr

                stdout_path = tdir / "driver.stdout"
                stderr_path = tdir / "driver.stderr"
                with open(stdout_path, "wb") as out_fh, open(stderr_path, "wb") as err_fh:
                    proc_obj = subprocess.Popen(
                        cmd, stdin=subprocess.PIPE, stdout=out_fh, stderr=err_fh, text=True,
                    )
                    acked_seen: set[str] = set()
                    try:
                        deadline = proof.time.monotonic() + 20.0
                        while proof.time.monotonic() < deadline and proc_obj.poll() is None:
                            if stage_file.exists():
                                try:
                                    cur = stage_file.read_text(encoding="utf-8").strip()
                                except OSError:
                                    cur = ""
                                if cur.startswith("STAGE:"):
                                    st_name = cur[len("STAGE:"):]
                                    if st_name == hold_stage_name:
                                        # Wait briefly for fake_app to detect stage_file and emit overflow;
                                        # driver should fail closed and unlink stage_file on its own.
                                        proof.time.sleep(0.03)
                                    elif st_name not in acked_seen:
                                        acked_seen.add(st_name)
                                        assert proc_obj.stdin is not None
                                        try:
                                            proc_obj.stdin.write("\n")
                                            proc_obj.stdin.flush()
                                        except BrokenPipeError:
                                            break
                                        # Wait until stage clears or changes.
                                        clear_end = proof.time.monotonic() + 3.0
                                        while proof.time.monotonic() < clear_end and proc_obj.poll() is None:
                                            try:
                                                if not stage_file.exists() or stage_file.read_text(encoding="utf-8").strip() != cur:
                                                    break
                                            except OSError:
                                                break
                                            proof.time.sleep(0.01)
                            proof.time.sleep(0.01)
                        proc_obj.wait(timeout=10)
                    finally:
                        if proc_obj.stdin is not None:
                            try:
                                proc_obj.stdin.close()
                            except OSError:
                                pass
                        if proc_obj.poll() is None:
                            proc_obj.kill()
                            proc_obj.wait(timeout=5)
                out_txt = stdout_path.read_text(encoding="utf-8", errors="replace")
                err_txt = stderr_path.read_text(encoding="utf-8", errors="replace")
                return proc_obj.returncode, out_txt, err_txt

            # 1. Exact-limit boundary control: 65,536 bytes with NO extra bytes during hold succeeds cleanly.
            rc, out_txt, err_txt = run_case("list-exact-ok", use_ack=True, hold_stage_name=None)
            self.assertEqual(rc, 0, f"list-exact-ok failed: {err_txt}\n{res_file.read_text(encoding='utf-8')}")
            res_obj = json.loads(res_file.read_text(encoding="utf-8"))
            self.assertEqual(res_obj["status"], "ok")
            self.assertEqual(res_obj["list_prompt_state"], "prompt_seen")
            for p in all_pws:
                self.assertFalse(p.exists(), f"list-exact-ok: {p} leaked")
            for sec in pw_map.values():
                for txt in (out_txt, err_txt, res_file.read_text(), scr_file.read_text(), tr_file.read_text()):
                    self.assertNotIn(sec, txt)

            # 2. Fail-closed overflow matrix across initial list, plan, apply, and post-update list paths.
            # Covers: overflow BEFORE hold (foreign/duplicate), exact-65536 BEFORE hold then overflow DURING hold
            # (foreign/duplicate), crossing 65536 DURING hold (foreign), and post-answer monitoring overflow.
            overflow_cases = [
                # (mode, use_ack, hold_stage, state_key, blocked_pw_name)
                ("list-before-foreign", False, None, "list_prompt_state", "UPG_LIST.pw"),
                ("list-before-foreign", True, "polkit_list", "list_prompt_state", "UPG_LIST.pw"),
                ("list-before-duplicate", False, None, "list_prompt_state", "UPG_LIST.pw"),
                ("list-exact-hold-foreign", True, "polkit_list", "list_prompt_state", "UPG_LIST.pw"),
                ("list-exact-hold-duplicate", True, "polkit_list", "list_prompt_state", "UPG_LIST.pw"),
                ("list-cross-hold-foreign", True, "polkit_list", "list_prompt_state", "UPG_LIST.pw"),
                ("plan-before-foreign", False, None, "plan_prompt_state", "UPG_PLAN.pw"),
                ("plan-exact-hold-duplicate", True, "polkit_plan", "plan_prompt_state", "UPG_PLAN.pw"),
                ("apply-before-duplicate", False, None, "apply_prompt_state", "UPG_APPLY.pw"),
                ("apply-exact-hold-foreign", True, "polkit_apply", "apply_prompt_state", "UPG_APPLY.pw"),
                ("post-before-foreign", False, None, "list_post_prompt_state", "UPG_LIST_POST.pw"),
                ("post-exact-hold-foreign", True, "polkit_list_post", "list_post_prompt_state", "UPG_LIST_POST.pw"),
                ("post-exact-hold-duplicate", True, "polkit_list_post", "list_post_prompt_state", "UPG_LIST_POST.pw"),
                ("post-cross-hold-foreign", True, "polkit_list_post", "list_post_prompt_state", "UPG_LIST_POST.pw"),
                ("post-after-overflow-second-banner", False, None, "list_post_prompt_state", None),
            ]
            for mode, use_ack, hold_stage_name, state_key, blocked_pw_name in overflow_cases:
                with self.subTest(mode=mode, use_ack=use_ack):
                    rc, out_txt, err_txt = run_case(mode, use_ack=use_ack, hold_stage_name=hold_stage_name)
                    self.assertNotEqual(rc, 0, f"{mode}: unexpectedly exited 0")
                    self.assertFalse(stage_file.exists(), f"{mode}: stage_file not cleaned up")
                    for p in all_pws:
                        self.assertFalse(p.exists(), f"{mode}: {p} leaked")
                    res_obj = json.loads(res_file.read_text(encoding="utf-8"))
                    self.assertEqual(res_obj["status"], "fail", f"{mode}: {res_obj}")
                    self.assertEqual(res_obj[state_key], "transcript_overflow", f"{mode}: {res_obj}")
                    self.assertIn("overflow", res_obj.get("error", "").lower(), f"{mode}: {res_obj}")
                    # Verify zero credential transmission for the overflowing prompt!
                    rx_bytes = rx_log.read_bytes() if rx_log.exists() else b""
                    if blocked_pw_name is not None:
                        self.assertNotIn(
                            pw_map[blocked_pw_name].encode("utf-8"),
                            rx_bytes,
                            f"{mode}: credential {blocked_pw_name} was transmitted to PTY!",
                        )
                    # Verify no plaintext secrets leaked into stdout, stderr, or artifacts.
                    for sec in pw_map.values():
                        for txt in (out_txt, err_txt, res_file.read_text(), scr_file.read_text(), tr_file.read_text()):
                            self.assertNotIn(sec, txt, f"{mode}: secret leaked")

    def test_sc_ui_transcript_overflow_locks_credentials_and_fails_evidence(self):
        # Verify run_guest_sc_ui locks credentials when a stage closes early on overflow and guest exits non-zero.
        vm = mock.Mock(name="vm_overflow")
        vm.alive.return_value = True
        vm.credentials_locked = False
        vm.shot.return_value = True

        # poll_proof sequence: started -> STAGE:polkit_list_post appears -> stage disappears before ack -> rc=1.
        stage_polls = iter(["STAGE:polkit_list_post\n", None])
        done_polls = iter([None, None, "rc=1\n"])

        def fake_poll(_proof, name):
            if name == "UPG_SC.started":
                return "STARTED\n"
            if name == "UPG_SC.stage":
                return next(stage_polls, None)
            if name == "UPG_SC.done":
                return next(done_polls, "rc=1\n")
            return None

        with mock.patch.object(proof, "poll_proof", side_effect=fake_poll), \
             mock.patch.object(proof, "screen"), \
             mock.patch.object(proof.time, "sleep"):
            ok, err, shots = proof.run_guest_sc_ui(
                vm, "/tmp/proof.img", "u040-sc-ui.sh", "UPG_SC.done", 30,
                {"polkit_list_post": "/tmp/polkit_list_post.png"},
            )
        self.assertFalse(ok)
        self.assertIn("rc=1", err)
        self.assertFalse(shots["polkit_list_post"])
        vm.keys.assert_not_called()
        self.assertIs(proof.credentials_locked(vm), True)

        # Verify evaluate_upgraded_040_evidence fails closed if any prompt state is transcript_overflow.
        for key in ("list_prompt_state", "plan_prompt_state", "apply_prompt_state", "list_post_prompt_state"):
            sc_res = {
                "status": "fail",
                "error": "RuntimeError: polkit transcript buffer overflowed",
                "ui_count_before": 2,
                "ui_summary_before": "2 updates, 1 security, 0 selected",
                "ui_count_after": 0,
                "ui_summary_after": "0 updates, 0 security, 0 selected",
                "result_complete": True,
                "rpm_updated": 2,
                "rpm_failed": 0,
                "list_prompt_state": "prompt_seen",
                "plan_prompt_state": "prompt_seen",
                "apply_prompt_state": "prompt_seen",
                "list_post_prompt_state": "prompt_seen",
                "app_exit_rc": 0,
                "stages_completed": [],
            }
            sc_res[key] = "transcript_overflow"
            ev = (
                "=== SECTION: pre_counts ===\nroot_count=2\nroot_rc=100\nrepolist_rc=0\n"
                "=== SECTION: sc_driver_rc ===\nsc_driver_rc=1\n"
                "=== SECTION: sc_result_json ===\n" + json.dumps(sc_res) + "\n"
                "=== SECTION: prompt_transcript ===\n"
                "--- UPG_LIST ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\nPassword: [REDACTED]\n"
                "--- UPG_PLAN ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\nPassword: [REDACTED]\n"
                "--- UPG_APPLY ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-all ====\nPassword: [REDACTED]\n"
                "--- UPG_LIST_POST ---\n==== AUTHENTICATING FOR org.avalonos.softwarecenter.update-list ====\nPassword: [REDACTED]\n"
            )
            checks = proof.evaluate_upgraded_040_evidence(ev, True, {})
            self.assertFalse(checks["Software Center polkit prompts verified"], f"{key}: polkit prompts check should fail")
            self.assertFalse(checks["Software Center UI Update all succeeded"], f"{key}: update all check should fail")


class FirstbootTuiClassifierAndWaitTests(unittest.TestCase):
    """kh5: verify first-boot P6 page classification, bounded polling, and fail-closed errors."""

    @staticmethod
    def _make_ppm(width: int, height: int, segments: list[tuple[tuple[int, int, int], int]]) -> bytes:
        total = width * height
        body = bytearray()
        count = 0
        for rgb, n in segments:
            body.extend(bytes(rgb) * n)
            count += n
        assert count == total, (count, total)
        return ("P6\n%d %d\n255\n" % (width, height)).encode("ascii") + bytes(body)

    def test_firstboot_ppm_measured_screen_signatures(self):
        bg = proof.FIRSTBOOT_BG_RGB
        forest = proof.FIRSTBOOT_FOREST_RGB
        magenta = proof.FIRSTBOOT_MAGENTA_RGB
        text = proof.VT2_FG_RGB
        bright_green = (57, 255, 20)
        teal = (26, 107, 74)
        other = (80, 90, 100)

        # Time-zone page: bg 97.4%, forest 0.88%, text 0.7%, bright green 0.6%, no magenta.
        tz_img = self._make_ppm(100, 100, [
            (bg, 9740), (forest, 88), (text, 70), (bright_green, 60), (other, 42),
        ])
        self.assertTrue(proof.is_firstboot_tz_ppm(tz_img))
        self.assertFalse(proof.is_firstboot_user_page_ppm(tz_img))

        # "create your user" page: bg 91.1%, forest 7.9%, teal 0.9%, no magenta.
        user_img = self._make_ppm(100, 100, [
            (bg, 9110), (forest, 790), (teal, 90), (other, 10),
        ])
        self.assertFalse(proof.is_firstboot_tz_ppm(user_img))
        self.assertTrue(proof.is_firstboot_user_page_ppm(user_img))

        # Greeter after first boot: bg 98.2%, bright green 0.69%, forest 0.60%, magenta 0.32%.
        greeter_img = self._make_ppm(100, 100, [
            (bg, 9820), (bright_green, 69), (forest, 60), (magenta, 32), (other, 19),
        ])
        self.assertFalse(proof.is_firstboot_tz_ppm(greeter_img))
        self.assertFalse(proof.is_firstboot_user_page_ppm(greeter_img))

        # Initrd / boot console: black ~90%, grey (170,170,170), white.
        boot_img = self._make_ppm(100, 100, [
            ((0, 0, 0), 9000), ((170, 170, 170), 800), ((255, 255, 255), 200),
        ])
        self.assertFalse(proof.is_firstboot_tz_ppm(boot_img))
        self.assertFalse(proof.is_firstboot_user_page_ppm(boot_img))
        self.assertFalse(proof.is_text_console_ppm(boot_img))

        # VT2 getty/shell: bg ~97%, text ~3%, no forest green.
        vt2_img = self._make_ppm(100, 100, [
            (bg, 9700), (text, 300),
        ])
        self.assertFalse(proof.is_firstboot_tz_ppm(vt2_img))
        self.assertFalse(proof.is_firstboot_user_page_ppm(vt2_img))
        self.assertTrue(proof.is_text_console_ppm(vt2_img))

    def test_firstboot_ppm_exact_thresholds_and_tolerance(self):
        bg = proof.FIRSTBOOT_BG_RGB
        forest = proof.FIRSTBOOT_FOREST_RGB
        magenta = proof.FIRSTBOOT_MAGENTA_RGB
        other = (80, 90, 100)

        # TZ background boundary: >= 85% (8500/10000).
        self.assertTrue(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg, 8500), (forest, 30), (other, 1470)]),
        ))
        self.assertFalse(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg, 8499), (forest, 30), (other, 1471)]),
        ))

        # TZ forest min boundary: >= 0.3% (30/10000).
        self.assertTrue(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg, 9000), (forest, 30), (other, 970)]),
        ))
        self.assertFalse(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg, 9000), (forest, 29), (other, 971)]),
        ))

        # TZ forest max (< 3%) vs user forest min (>= 3%): mutually exclusive at 300/10000.
        at_299 = self._make_ppm(100, 100, [(bg, 9000), (forest, 299), (other, 701)])
        at_300 = self._make_ppm(100, 100, [(bg, 9000), (forest, 300), (other, 700)])
        self.assertTrue(proof.is_firstboot_tz_ppm(at_299))
        self.assertFalse(proof.is_firstboot_user_page_ppm(at_299))
        self.assertFalse(proof.is_firstboot_tz_ppm(at_300))
        self.assertTrue(proof.is_firstboot_user_page_ppm(at_300))

        # User background boundary: >= 80% (8000/10000).
        self.assertTrue(proof.is_firstboot_user_page_ppm(
            self._make_ppm(100, 100, [(bg, 8000), (forest, 300), (other, 1700)]),
        ))
        self.assertFalse(proof.is_firstboot_user_page_ppm(
            self._make_ppm(100, 100, [(bg, 7999), (forest, 300), (other, 1701)]),
        ))

        # Magenta boundary: < 0.05% (4/10000 passes, 5/10000 fails) for both pages.
        self.assertTrue(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg, 9000), (forest, 100), (magenta, 4), (other, 896)]),
        ))
        self.assertFalse(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg, 9000), (forest, 100), (magenta, 5), (other, 895)]),
        ))
        self.assertTrue(proof.is_firstboot_user_page_ppm(
            self._make_ppm(100, 100, [(bg, 9000), (forest, 500), (magenta, 4), (other, 496)]),
        ))
        self.assertFalse(proof.is_firstboot_user_page_ppm(
            self._make_ppm(100, 100, [(bg, 9000), (forest, 500), (magenta, 5), (other, 495)]),
        ))

        # Tolerance boundary: +-8 per channel matches, +-9 does not.
        tol = proof.FIRSTBOOT_COLOR_TOLERANCE
        self.assertEqual(tol, 8)
        bg_in = (bg[0] + tol, bg[1] - tol, bg[2] + tol)
        bg_out = (bg[0] + tol + 1, bg[1], bg[2])
        fg_in = (forest[0] - tol, forest[1] + tol, forest[2] - tol)
        fg_out = (forest[0], forest[1] + tol + 1, forest[2])
        mg_in = (magenta[0] + tol, magenta[1] - tol, magenta[2] + tol)
        mg_out = (magenta[0], magenta[1], magenta[2] + tol + 1)

        self.assertTrue(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg_in, 9500), (fg_in, 100), (other, 400)]),
        ))
        self.assertFalse(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg_out, 9500), (fg_in, 100), (other, 400)]),
        ))
        self.assertFalse(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg_in, 9500), (fg_out, 100), (other, 400)]),
        ))
        self.assertFalse(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg_in, 9500), (fg_in, 100), (mg_in, 5), (other, 395)]),
        ))
        self.assertTrue(proof.is_firstboot_tz_ppm(
            self._make_ppm(100, 100, [(bg_in, 9500), (fg_in, 100), (mg_out, 5), (other, 395)]),
        ))

    def test_firstboot_ppm_malformed_and_bounded_inputs(self):
        valid_tz = self._make_ppm(100, 100, [(proof.FIRSTBOOT_BG_RGB, 9900), (proof.FIRSTBOOT_FOREST_RGB, 100)])
        bad_inputs = (
            None,
            "P6\n1 1\n255\nabc",
            bytearray(valid_tz),
            b"",
            valid_tz[:-1],
            valid_tz + b"x",
            b"P6\n0 1\n255\n",
            b"P6\n1 0\n255\n",
            b"P3\n1 1\n255\nabc",
            b"P6\n1 1\n65535\n" + b"\x00" * 6,
            b"P6\n99999 99999\n255\n",
            b"x" * (proof.VT2_PPM_MAX_BYTES + 1),
        )
        for bad in bad_inputs:
            self.assertFalse(proof.is_firstboot_tz_ppm(bad))
            self.assertFalse(proof.is_firstboot_user_page_ppm(bad))

    def test_firstboot_screendump_cleanup_and_errors(self):
        tz_img = self._make_ppm(100, 100, [(proof.FIRSTBOOT_BG_RGB, 9900), (proof.FIRSTBOOT_FOREST_RGB, 100)])
        user_img = self._make_ppm(100, 100, [(proof.FIRSTBOOT_BG_RGB, 9200), (proof.FIRSTBOOT_FOREST_RGB, 800)])
        with tempfile.TemporaryDirectory() as out:
            vm = mock.Mock(out=out)

            def write_img(payload):
                def _capture(command, args):
                    self.assertEqual(command, "screendump")
                    self.assertEqual(args["format"], "ppm")
                    Path(args["filename"]).write_bytes(payload)
                    return {"return": {}}
                return _capture

            vm.ex.side_effect = write_img(tz_img)
            self.assertTrue(proof.firstboot_tz_visible(vm))
            self.assertFalse(proof.firstboot_user_page_visible(vm))
            self.assertEqual(list(Path(out).iterdir()), [])

            vm.ex.side_effect = write_img(user_img)
            self.assertTrue(proof.firstboot_user_page_visible(vm))
            self.assertFalse(proof.firstboot_tz_visible(vm))
            self.assertEqual(list(Path(out).iterdir()), [])

            def replace_file(_command, args):
                target = Path(args["filename"])
                target.unlink()
                target.write_bytes(tz_img)
                return {"return": {}}

            vm.ex.side_effect = replace_file
            with self.assertRaisesRegex(RuntimeError, "first-boot screendump file changed"):
                proof.firstboot_tz_visible(vm)
            self.assertEqual(list(Path(out).iterdir()), [])

            def oversized(_command, args):
                os.truncate(args["filename"], proof.VT2_PPM_MAX_BYTES + 1)
                return {"return": {}}

            vm.ex.side_effect = oversized
            self.assertFalse(proof.firstboot_user_page_visible(vm))
            self.assertEqual(list(Path(out).iterdir()), [])

            vm.ex.side_effect = RuntimeError("QMP failure")
            with self.assertRaisesRegex(RuntimeError, "QMP failure"):
                proof.firstboot_tz_visible(vm)
            self.assertEqual(list(Path(out).iterdir()), [])

            vm.ex.side_effect = None
            vm.ex.return_value = {"error": {}}
            with self.assertRaisesRegex(RuntimeError, "first-boot screendump failed"):
                proof.firstboot_user_page_visible(vm)
            self.assertEqual(list(Path(out).iterdir()), [])

    def test_firstboot_tui_waits_for_pages_before_typing(self):
        vm = mock.Mock(tag="fresh", credentials_locked=False)
        with mock.patch.object(proof, "firstboot_tz_visible", side_effect=[False, False, True]) as tz_vis, \
             mock.patch.object(proof, "firstboot_user_page_visible", side_effect=[False, True]) as user_vis, \
             mock.patch.object(proof.time, "sleep") as sleep, \
             mock.patch.object(proof, "log") as log:
            proof.firstboot_tui(vm, "qa", "pw", tz=True)
        self.assertEqual(tz_vis.call_count, 3)
        self.assertEqual(user_vis.call_count, 2)
        self.assertEqual(log.call_args_list, [
            mock.call("firstboot wait 1 for fresh"),
            mock.call("firstboot wait 2 for fresh"),
            mock.call("firstboot wait 1 for fresh"),
        ])
        self.assertEqual(vm.method_calls, [
            mock.call.combo("ctrl", "alt", "f1"),
            mock.call.combo("ctrl", "alt", "f1"),
            mock.call.combo("ctrl", "alt", "f1"),
            mock.call.keys(["ret"]),
            mock.call.combo("ctrl", "alt", "f1"),
            mock.call.type_text("qa"),
            mock.call.keys(["tab"]),
            mock.call.type_text("pw", secret=True),
            mock.call.keys(["tab"]),
            mock.call.type_text("pw", secret=True),
            mock.call.keys(["tab"]),
            mock.call.keys(["tab"]),
            mock.call.keys(["tab"]),
            mock.call.type_text("pw", secret=True),
            mock.call.keys(["tab"]),
            mock.call.type_text("pw", secret=True),
            mock.call.keys(["ret"]),
        ])
        self.assertEqual(sleep.call_args_list, [
            mock.call(proof.FIRSTBOOT_POLL_WAIT),
            mock.call(proof.FIRSTBOOT_POLL_WAIT),
            mock.call(proof.FIRSTBOOT_POLL_WAIT),
            mock.call(proof.FIRSTBOOT_POLL_WAIT),
            mock.call(proof.FIRSTBOOT_POLL_WAIT),
            mock.call(1),
            mock.call(40),
        ])

        # tz=False skips the time-zone poll and TZ Enter, and still waits for user page.
        vm.reset_mock()
        with mock.patch.object(proof, "firstboot_tz_visible") as tz_vis, \
             mock.patch.object(proof, "firstboot_user_page_visible", side_effect=[False, True]) as user_vis, \
             mock.patch.object(proof.time, "sleep"), \
             mock.patch.object(proof, "log") as log:
            proof.firstboot_tui(vm, "qa", "pw", tz=False)
        tz_vis.assert_not_called()
        self.assertEqual(user_vis.call_count, 2)
        self.assertEqual(log.call_args_list, [mock.call("firstboot wait 1 for fresh")])
        self.assertEqual(vm.method_calls[:2], [
            mock.call.combo("ctrl", "alt", "f1"),
            mock.call.combo("ctrl", "alt", "f1"),
        ])
        self.assertEqual(vm.method_calls[2], mock.call.type_text("qa"))

    def test_firstboot_tui_fails_closed_before_typing_passwords(self):
        # TZ page never appears.
        vm = mock.Mock(tag="fresh", credentials_locked=False)
        with mock.patch.object(proof, "firstboot_tz_visible", return_value=False) as tz_vis, \
             mock.patch.object(proof, "firstboot_user_page_visible") as user_vis, \
             mock.patch.object(proof.time, "sleep"), \
             mock.patch.object(proof, "log") as log:
            with self.assertRaisesRegex(RuntimeError, r"^first-boot TUI not reached$"):
                proof.firstboot_tui(vm, "qa", "unused-test-value", tz=True)
        self.assertEqual(tz_vis.call_count, proof.FIRSTBOOT_TZ_WAIT_ATTEMPTS)
        user_vis.assert_not_called()
        self.assertEqual(vm.combo.call_count, proof.FIRSTBOOT_TZ_WAIT_ATTEMPTS)
        vm.keys.assert_not_called()
        vm.type_text.assert_not_called()
        vm.line.assert_not_called()
        vm.line_secret.assert_not_called()
        for call in log.call_args_list:
            self.assertNotIn("unused-test-value", str(call))

        # TZ page appears, user page never appears.
        vm.reset_mock()
        with mock.patch.object(proof, "firstboot_tz_visible", return_value=True) as tz_vis, \
             mock.patch.object(proof, "firstboot_user_page_visible", return_value=False) as user_vis, \
             mock.patch.object(proof.time, "sleep"), \
             mock.patch.object(proof, "log") as log:
            with self.assertRaisesRegex(RuntimeError, r"^first-boot TUI not reached$"):
                proof.firstboot_tui(vm, "qa", "unused-test-value", tz=True)
        self.assertEqual(tz_vis.call_count, 1)
        self.assertEqual(user_vis.call_count, proof.FIRSTBOOT_USER_WAIT_ATTEMPTS)
        self.assertEqual(vm.keys.call_args_list, [mock.call(["ret"])])
        vm.type_text.assert_not_called()
        vm.line.assert_not_called()
        vm.line_secret.assert_not_called()
        for call in log.call_args_list:
            self.assertNotIn("unused-test-value", str(call))

        # tz=False, user page never appears.
        vm.reset_mock()
        with mock.patch.object(proof, "firstboot_tz_visible") as tz_vis, \
             mock.patch.object(proof, "firstboot_user_page_visible", return_value=False) as user_vis, \
             mock.patch.object(proof.time, "sleep"), \
             mock.patch.object(proof, "log"):
            with self.assertRaisesRegex(RuntimeError, r"^first-boot TUI not reached$"):
                proof.firstboot_tui(vm, "qa", "unused-test-value", tz=False)
        tz_vis.assert_not_called()
        self.assertEqual(user_vis.call_count, proof.FIRSTBOOT_USER_WAIT_ATTEMPTS)
        vm.keys.assert_not_called()
        vm.type_text.assert_not_called()

    def test_step_boot_and_check_stops_vm_and_locks_when_firstboot_not_reached(self):
        fake_vm = mock.Mock(tag="fresh", credentials_locked=False)
        fake_vm.alive.return_value = True
        with tempfile.TemporaryDirectory() as out, \
             mock.patch.object(proof, "make_proof"), \
             mock.patch.object(proof, "VM", return_value=fake_vm), \
             mock.patch.object(proof, "firstboot_tz_visible", return_value=False), \
             mock.patch.object(proof, "vt2_login") as vt2_login, \
             mock.patch.object(proof, "screen") as screen, \
             mock.patch.object(proof.time, "sleep"), \
             mock.patch.object(proof, "log"):
            with self.assertRaisesRegex(RuntimeError, r"^first-boot TUI not reached$"):
                proof.step_boot_and_check(
                    "autoupdate-uefi", ("code", "vars"), "disk.qcow2", "kit",
                    out, "fresh", "qa", "unused-test-value", os.path.join(out, "proof.img"),
                    4096, 1, first_boot=True,
                )
        self.assertTrue(fake_vm.credentials_locked)
        fake_vm.type_text.assert_not_called()
        vt2_login.assert_not_called()
        screen.assert_called_once_with(fake_vm)
        fake_vm.stop.assert_called_once()


if __name__ == '__main__':
    unittest.main()
