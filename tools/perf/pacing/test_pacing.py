import itertools
import unittest
from statistics import median
from unittest.mock import patch

import replay
import sandbox


class ArchiveTests(unittest.TestCase):
    def test_holm_monotonicity(self):
        self.assertEqual(replay.holm({"x": .125, "y": .125, "z": .25}),
                         {"x": .375, "y": .375, "z": .375})

    def test_paired_signs(self):
        self.assertEqual(replay.paired([1] * 6, [0] * 6), 2 / 64)
        self.assertEqual(replay.paired([0, 1], [1, 0]), 1)
        self.assertEqual(replay.mw([1, 1], [1, 1]), 1)
        with self.assertRaises(ValueError):
            replay.paired([1], [])

    def test_bootstrap_against_complete_enumeration(self):
        a, b = [0, 2, 5, 1], [3, 5, 7, 0]
        deltas = [median(b[i] for i in v) - median(a[i] for i in v)
                  for v in itertools.product(range(4), repeat=4)]
        self.assertEqual(replay.bootstrap_ci(a, b),
                         [replay.percentile(deltas, p) for p in (0.025, 0.975)])

    def test_reject_duplicate_or_partial_rounds(self):
        rows = [dict(arm=k, round=i) for k in replay.ARMS for i in range(1, 7)]
        for broken in (rows[:-1], rows + rows[:1], rows[:-1] + rows[:1]):
            with self.assertRaises(ValueError):
                replay.confirmation(broken)

    def test_payload_and_total_are_separate(self):
        reference = dict(s1_mbps=[4] * 5, payload_mbps=[8] * 5, s4_mbps=[8] * 5,
                         idle=[20], loaded=[21], idle_reference=20, incomplete=0,
                         rtx1_pct=0, rtx4_pct=0, cpu4_pct=1, softirq4_pct=1)
        data = {k: reference for k in replay.BASE}
        data["arm"] = dict(reference, s1_mbps=[2] * 5, loaded=[20, 270])
        s = replay.screening(data)
        self.assertEqual(s["spikes"], 1)
        self.assertEqual(s["arms"]["arm"]["payload_mbps_holm"], 1)
        self.assertLess(s["arms"]["arm"]["s1_mbps_holm"], .05)


class SandboxTests(unittest.TestCase):
    def test_no_host_interface_or_default_ceiling(self):
        commands = sandbox.plan()
        self.assertEqual(sum("rate" in c for c in commands), 1)
        self.assertEqual(sum(sandbox.TARGET + "/32" in c for c in commands), 1)
        for c in commands:
            if c[0] == "tc":
                self.assertEqual(c[c.index("dev") + 1], sandbox.DEV)
            self.assertNotIn("replace", c)
            self.assertNotIn("del", c)

    @patch("sandbox.subprocess.check_output")
    @patch("sandbox.sys.platform", "win32")
    def test_no_subprocess_without_isolation(self, called):
        with self.assertRaises(RuntimeError):
            sandbox.run()
        called.assert_not_called()

    @patch("sandbox.subprocess.check_output")
    @patch("sandbox.sys.platform", "linux")
    @patch("sandbox.ctypes.CDLL")
    @patch("sandbox.os.stat")
    def test_unchanged_namespace_is_fatal(self, stat, dll, called):
        stat.return_value.st_ino = 23
        dll.return_value.unshare.return_value = 0
        with self.assertRaises(RuntimeError):
            sandbox.run()
        called.assert_not_called()

    def test_missing_counter_is_not_zero(self):
        fq = dict(kind="fq", handle="10:", bytes=10, drops=0)
        self.assertEqual(sandbox.counter([fq], "fq", "10:"), (10, 0))
        for rows in ([], [fq, fq], [dict(fq, handle="10")]):
            with self.assertRaises(ValueError):
                sandbox.counter(rows, "fq", "10:")
        del fq["drops"]
        with self.assertRaises(KeyError):
            sandbox.counter([fq], "fq", "10:")


if __name__ == "__main__":
    unittest.main()
