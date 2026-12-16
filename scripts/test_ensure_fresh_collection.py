#!/usr/bin/env python3
"""ensure_fresh_collection の判定ロジックのテスト（ネット不使用）。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from ensure_fresh_collection import is_stale  # noqa: E402


class StaleTest(unittest.TestCase):
    def test_none_is_stale(self):
        self.assertTrue(is_stale(None, 1_000_000, 6))

    def test_recent_is_fresh(self):
        self.assertFalse(is_stale(1_000_000 - 3600, 1_000_000, 6))

    def test_old_is_stale(self):
        self.assertTrue(is_stale(1_000_000 - 7 * 3600, 1_000_000, 6))

    def test_boundary_is_fresh(self):
        self.assertFalse(is_stale(1_000_000 - 6 * 3600, 1_000_000, 6))


if __name__ == "__main__":
    unittest.main()
