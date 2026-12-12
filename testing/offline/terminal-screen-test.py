#!/usr/bin/env python3
"""The PTY gate must inspect terminal state, not byte-stream fragments."""
import unittest
from terminal_screen import screen_text


class TerminalScreenTests(unittest.TestCase):
    def test_cursor_updates_reconstruct_message(self):
        data = b'\x1b[3;4Hroot passwzrd: password must be at least 14 characters'
        data += b'\x1b[3;14Ho'
        self.assertIn('root password: password must be at least 14 characters', screen_text(data))

    def test_clear_removes_old_contents(self):
        self.assertNotIn('stale', screen_text(b'stale\x1b[2J\x1b[Hnew'))


if __name__ == '__main__':
    unittest.main()
