"""Regression checks for paired workload measurements."""

import unittest

from bench_workloads import latency_summary, paired_interval


class LatencySummaryTests(unittest.TestCase):
    def test_nearest_rank_and_pair_order(self):
        times = list(range(20, 0, -1))
        self.assertEqual(latency_summary(times), (10.5, 19))
        self.assertEqual(times, list(range(20, 0, -1)))
        self.assertEqual(latency_summary(times[1:]), (10, 19))
        self.assertEqual(latency_summary([17]), (17, 17))

    def test_empty(self):
        with self.assertRaises(ValueError):
            latency_summary([])


class WorkloadIntervals(unittest.TestCase):
    def test_process_pairs_stay_together(self):
        times = [8, 96, 12, 40, 16, 24, 200, 88, 120, 60]
        self.assertEqual(paired_interval(times, [n // 2 for n in times], 1), (-50, -50))

    def test_cycles_stay_together(self):
        # The same two latencies occur in the opposite order in each process.
        self.assertEqual(paired_interval([1, 9] * 10, [9, 1] * 10, 2), (0, 0))

    def test_variation_and_repeatability(self):
        samples = [100] * 10, [50, 150] * 5, 1
        lo, hi = paired_interval(*samples)
        self.assertLess(lo, 0)
        self.assertGreater(hi, 0)
        self.assertEqual((lo, hi), paired_interval(*samples))

    def test_incomplete_pairs(self):
        for args in [([], [], 1), ([1], [1, 2], 1), ([1], [1], 2), ([1], [1], 0)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                paired_interval(*args)


if __name__ == "__main__":
    unittest.main()
