# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Regressions for the literal-name parser used by both symbol oracles."""
import unittest

from compare_oracles import nm_record


class NmNames(unittest.TestCase):
    def test_riscv_assembler_space(self):
        self.assertEqual(nm_record('.L0  t 78 '), ('.L0 ', 't', 0x78))

    def test_embedded_spaces(self):
        self.assertEqual(nm_record('name with spaces T 20 f'), ('name with spaces', 'T', 0x20))

    def test_regular_and_undefined(self):
        self.assertEqual(nm_record('function T 20 f'), ('function', 'T', 0x20))
        self.assertIsNone(nm_record('external U         '))


if __name__ == '__main__':
    unittest.main()
