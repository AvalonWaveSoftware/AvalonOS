#!/usr/bin/env python3
"""Check stable daily-name fixtures against the base Python implementation."""
import importlib.machinery
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
src = Path(__file__).resolve().parents[2]
reference = src / 'overlay/usr/bin/avalonos-make-user'
loader = importlib.machinery.SourceFileLoader('make_user_reference_fixtures', str(reference))
spec = importlib.util.spec_from_loader(loader.name, loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
fixtures = src / 'testing/offline/fixtures/rust-parity/make-user/names.tsv'


class SharedNameFixtures(unittest.TestCase):
    def test_base_python_name_validation(self):
        for line in fixtures.read_text().splitlines():
            raw_name, state, expected = line.split('\t')
            name = '' if raw_name == '<empty>' else raw_name
            with self.subTest(name=name, state=state):
                with patch.object(module.pwd, 'getpwnam',
                                  side_effect=(lambda _: object()) if state == 'taken' else KeyError):
                    self.assertEqual(module.valid_name(name) or 'OK', expected)


if __name__ == '__main__':
    unittest.main()
