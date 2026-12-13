#!/usr/bin/env python3
"""Offline tests for VM proof delivery and lifecycle handling."""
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
        for body, marker in ((proof.GUEST_COLLECT, 'COLLECT'),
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


if __name__ == '__main__':
    unittest.main()
