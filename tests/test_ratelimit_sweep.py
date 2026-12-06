import unittest

from apicommons_line.modules.ratelimit import hit


class SweepTest(unittest.TestCase):
    """A line that sees many clients keeps only the windows still open."""

    def test_sweep_drops_windows_that_are_over(self):
        c = {"name": "default", "limit": 10, "window": 60.0, "key": "ip", "windows": {}}
        t0 = 1000.0
        for i in range(1000):
            hit(c, f"ip:10.0.{i // 250}.{i % 250}", t0)
        self.assertEqual(len(c["windows"]), 1000)
        n, _ = hit(c, "ip:192.0.2.1", t0 + 30)
        self.assertEqual((n, len(c["windows"])), (1, 1001))
        hit(c, "ip:192.0.2.1", t0 + 61)
        self.assertEqual(len(c["windows"]), 1)


if __name__ == "__main__":
    unittest.main()
