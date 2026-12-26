"""Run with unittest discover; independent exact expectation checks."""

from fractions import Fraction
import json
from pathlib import Path
import subprocess
import sys
import unittest

from fee_liquidity_economics import (
    ATOMS_PER_MICRO_RLD,
    ATOMS_PER_RLD,
    fee_break_even_volumes,
    fee_day,
    funded_full_days,
    mean_open_amount,
    unreplenished_export_budget,
)


class EconomicsFixture(unittest.TestCase):
    def test_fractional_cohort_overlap_and_zero_latency(self):
        releases = [(0, 100), (1, 200), (3, 1000)]
        # From t=1 to t=3: first cohort overlaps 1/2, second overlaps 3/2.
        self.assertEqual(mean_open_amount(releases, Fraction(3, 2), 1, 3), 175)
        self.assertEqual(mean_open_amount(releases, Fraction(0), 1, 3), 0)

    def test_single_route_daily_pulses_with_exact_fractional_latency(self):
        releases = [(d, 100) for d in range(8)]
        # Periodic overlap measured from day 4 to 8, after warm-up.
        self.assertEqual(mean_open_amount(releases, Fraction(9, 4), 4, 8), 225)
        # Before the warm-up, steady-flow law is not an exact finite-window result.
        self.assertEqual(mean_open_amount(releases, Fraction(9, 4), 0, 1), 100)

    def test_competing_source_demand_cannot_assume_an_inflow(self):
        self.assertEqual(unreplenished_export_budget(9, 2, 12), (4, 8, 1))
        self.assertEqual(unreplenished_export_budget(0, 2, 1), (0, 1, 0))

    def test_no_fee_reallocation_or_implicit_subsidy(self):
        fees = {"consensus": 2, "verification": 1, "archive": 3, "work_author": 1}
        costs = {"consensus": 35, "verification": 25, "archive": 60}
        revenues, margins = fee_day(20, fees, costs)
        self.assertEqual(sum(margins.values()), 0)
        self.assertEqual(margins["verification"], -5)
        self.assertEqual(revenues["work_author"], 20)
        self.assertEqual(fee_day(0, fees, costs)[1], {k: -v for k, v in costs.items()})

    def test_pooled_break_even_does_not_cover_every_role(self):
        fees = {"consensus": 2, "verification": 1, "archive": 3, "work_author": 1}
        costs = {"consensus": 35, "verification": 25, "archive": 60}
        roles, pooled = fee_break_even_volumes(fees, costs)
        self.assertEqual(roles, {"consensus": 18, "verification": 25, "archive": 20})
        self.assertEqual(pooled, 20)
        self.assertLess(min(fee_day(24, fees, costs)[1].values()), 0)
        self.assertEqual(min(fee_day(25, fees, costs)[1].values()), 0)

    def test_archive_runway_does_not_round_up(self):
        self.assertEqual(funded_full_days(1000, -30), 33)
        self.assertEqual(funded_full_days(1000, 0), None)
        self.assertEqual(funded_full_days(0, -1), 0)

    def test_invalid_inputs_do_not_silently_create_value(self):
        cases = (
            lambda: mean_open_amount([(0, -1)], Fraction(1), 0, 1),
            lambda: mean_open_amount([], Fraction(-1), 0, 1),
            lambda: mean_open_amount([], Fraction(1), 2, 2),
            lambda: unreplenished_export_budget(100, 0, 100),
            lambda: fee_day(1, {}, {}),
            lambda: funded_full_days(-1, 0),
        )
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    case()

    def test_script_runs_with_optimized_interpreter_and_exact_atoms(self):
        script = Path(__file__).with_name("fee_liquidity_economics.py")
        ordinary = subprocess.check_output([sys.executable, str(script)])
        optimized = subprocess.check_output([sys.executable, "-OO", str(script)])
        self.assertEqual(ordinary, optimized)
        report = json.loads(ordinary)
        physical = 1548 * ATOMS_PER_RLD + 66 * ATOMS_PER_RLD // 100
        self.assertEqual(int(report["flow"]["physical_mean_in_flight_atoms"]), physical)
        self.assertEqual(int(report["flow"]["payer_mean_result_unknown_atoms"]), 2 * physical)
        self.assertEqual(int(report["flow"]["payer_mean_unknown_after_delivery_atoms"]), physical)
        self.assertEqual(report["finite_source_no_inflows_or_delivery"]["unfunded_cohorts"], 1000)
        fees = report["post_issuance_fee_sensitivity"]
        self.assertEqual(fees["archival_funded_full_days_at_10"], 33)
        self.assertEqual(int(fees["archival_reserve_atoms_after_last_full_day"]),
                         10 * ATOMS_PER_MICRO_RLD)


if __name__ == "__main__":
    unittest.main()
