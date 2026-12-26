import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.rule_engine import matches, norm_hex
from core.service import self_test


class EngineTest(unittest.TestCase):
    def test_hex_and_missing_field(self):
        self.assertEqual(norm_hex("0781"), "0x0781")
        self.assertFalse(matches(">", None, 30))
        self.assertTrue(matches("not_in", "0x1234", ["0x0781", "0x090c"]))
        self.assertFalse(matches("not_in", "0781", ["0x0781"]))

    def test_samples(self):
        self.assertEqual(self_test(), 0)


if __name__ == "__main__":
    unittest.main()
