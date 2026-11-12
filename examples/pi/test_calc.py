# SPDX-License-Identifier: Apache-2.0
import unittest

from calc import add


class Addition(unittest.TestCase):
    def test_add(self):
        self.assertEqual(add(2, 3), 5)
        self.assertEqual(add(-2, 3), 1)
