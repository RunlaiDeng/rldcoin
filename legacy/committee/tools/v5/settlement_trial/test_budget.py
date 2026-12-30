"""Accounting and argument checks only. No settlement commands or proof fixtures."""
import argparse
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import budget


def observations(n):
    result = []
    for i in range(n):
        for arm in (budget.ARMS if i % 2 == 0 else budget.ARMS[::-1]):
            reference = arm == "reference"
            result.append(dict(
                pair=i+1, arm=arm,
                generation=dict(cpu_ns=80 if reference else 30, wall_ns=100, peak_rss_kib=90+i),
                cold_verification=dict(cpu_ns=20 if reference else 10, wall_ns=50, peak_rss_kib=50),
                reference_interop=dict(cpu_ns=60, wall_ns=70, peak_rss_kib=100+i)))
    return result


class SettlementBudget(unittest.TestCase):
    def test_interoperability_is_separate_and_not_discarded(self):
        stats = budget.summarize(observations(3), 3)
        self.assertTrue(stats["paired_replay_cost_evaluated"])
        self.assertEqual(stats["core_replay_cpu_reduction_percent"], 60)
        self.assertFalse(stats["compressed_proof_target_evaluated"])
        self.assertIsNone(stats["full_proof_cost_reduction_percent"])
        for arm, cost in zip(budget.ARMS, (300, 120), strict=True):
            totals = stats["totals"][arm]
            self.assertEqual(totals["core"], dict(cpu_ns=cost, wall_ns=450, peak_rss_kib=92))
            self.assertEqual(totals["reference_interop"], dict(cpu_ns=180, wall_ns=210, peak_rss_kib=102))
            self.assertEqual(totals["including_interop"],
                             dict(cpu_ns=cost+180, wall_ns=660, peak_rss_kib=102))

    def test_quick_measurement_is_never_an_evaluation(self):
        for n in (1, 2):
            result = budget.summarize(observations(n), n)
            self.assertFalse(result["paired_replay_cost_evaluated"])
            self.assertIsNone(result["core_replay_cpu_reduction_percent"])
            self.assertFalse(result["compressed_proof_target_evaluated"])
            self.assertIsNone(result["full_proof_cost_reduction_percent"])
            self.assertEqual(result["totals"]["reference"]["core"]["cpu_ns"], n*100)

    def test_missing_reordered_or_duplicate_samples_are_rejected(self):
        rows = observations(3)
        for invalid in [[], rows[:-1], rows[::-1], rows[:2]*3, rows+rows[:2],
                        rows[:2]+rows[2:4][::-1]+rows[4:]]:
            with self.assertRaises(ValueError):
                budget.summarize(invalid, 3)
        for count in (0, -1, True):
            with self.assertRaises(ValueError):
                budget.summarize([], count)

    def test_bad_measurements_are_rejected_in_every_phase(self):
        for phase in budget.PHASES:
            for key in budget.METRICS:
                for invalid in (0, -1, True, None, 0.5):
                    rows = observations(3)
                    rows[-1][phase][key] = invalid
                    with self.assertRaises(ValueError):
                        budget.summarize(rows, 3)

    def test_one_decimal_u64_argument(self):
        for valid in ("0", str(2**64-1)):
            self.assertEqual(budget.nonce_text(valid), valid)
        for invalid in ("00", str(2**64), "-1", "+1", "1:2", "1,2", " ", "1 ", "0x40"):
            with self.assertRaises(argparse.ArgumentTypeError):
                budget.nonce_text(invalid)


if __name__ == "__main__":
    unittest.main()
