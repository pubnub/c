"""Native pytest and unittest smoke fixture, independent of PubNub services."""

import unittest


class ArithmeticTest(unittest.TestCase):
    def test_sum(self) -> None:
        self.assertEqual(2 + 3, 5)
