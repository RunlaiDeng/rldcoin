import json
import unittest
from copy import deepcopy

if __package__:
    from .economy import SUPPLY, simulate, validate_policy
else:
    from economy import SUPPLY, simulate, validate_policy


def accounts(validators=0, archives=0, maintenance=0):
    return dict(validators=validators, archives=archives, maintenance=maintenance)


def phase(periods=1, tx=0, pledge=10000, funding=None, costs=None, growth=0):
    return dict(periods=periods, transactions=tx, pledged_bps=pledge,
                funding=funding or accounts(), costs=costs or accounts(), archive_growth=growth)


def scenario(*phases, opening=None):
    return dict(opening=opening or accounts(), phases=list(phases))


POLICY = dict(minimum_service=10, minimum_archive=2, minimum_work_author=3,
              shares_bps=accounts(5000, 3000, 2000))


class EconomyTests(unittest.TestCase):
    def test_only_pledged_service_funds_operations(self):
        for pledge in (0, 5000):
            with self.subTest(pledge=pledge):
                report = simulate(POLICY, scenario(phase(tx=1, pledge=pledge, costs=accounts(2, 2, 2))))
                self.assertEqual(report["service_allocated"], accounts(2, 1, 1) if pledge else accounts())
                self.assertEqual(report["archive_locked"], 2)
                self.assertEqual(report["work_author"], 3)
                self.assertEqual(report["service_retained"], 6 if pledge else 10)
                self.assertEqual(report["total_fees"], 15)
                self.assertEqual(report["shortfall"], accounts(0, 1, 1) if pledge else accounts(2, 2, 2))
                self.assertEqual(report["periods"][0]["minimum_transactions"], 2 if pledge else None)
                self.assertTrue(report["conserved"])

    def test_no_cross_spending_or_debt_rollover(self):
        model = scenario(phase(2, costs=accounts(1, 2), funding=accounts(1)),
                         phase(1, funding=accounts(0, 5)), opening=accounts(10, 3))
        original = deepcopy(model)
        r = simulate(POLICY, model)
        self.assertEqual(model, original)
        self.assertEqual(json.loads(json.dumps(r)), r)
        self.assertEqual(r["first_shortfall_period"], 2)
        self.assertEqual(r["shortfall"], accounts(0, 1))
        self.assertEqual(r["closing"], accounts(10, 5))
        self.assertEqual(r["paid"], accounts(2, 3))
        self.assertEqual(r["funding"], accounts(2, 5))
        self.assertEqual(r["periods"][0]["minimum_transactions"], 0)
        self.assertEqual(r["periods"][0]["minimum_recurring_transactions"], 1)
        for prior, current in zip(r["periods"], r["periods"][1:]):
            self.assertEqual(prior["closing"], current["opening"])

    def test_millennium_zero_volume_linear_storage_growth(self):
        r = simulate(POLICY, scenario(phase(1000, costs=accounts(0, 1), growth=1),
                                      opening=accounts(0, 55)))
        self.assertEqual(r["period_count"], 1000)
        self.assertEqual(r["first_shortfall_period"], 11)
        self.assertEqual(r["costs"]["archives"], 500500)
        self.assertEqual(r["shortfall"]["archives"], 500500 - 55)
        self.assertEqual(r["periods"][-1]["minimum_transactions"], 334)
        self.assertEqual(r["closing"], accounts())
        self.assertEqual(r["total_fees"], 0)

    def test_phase_reset_and_uninterrupted_service(self):
        r = simulate(POLICY, scenario(phase(2, tx=1, costs=accounts(5, 2, 2), growth=2),
                                      phase(3, tx=1, costs=accounts(5, 3, 2))))
        self.assertIsNone(r["first_shortfall_period"])
        self.assertEqual(r["closing"], accounts())
        self.assertEqual(r["costs"], accounts(25, 15, 10))
        self.assertEqual(r["archive_locked"], 10)

    def test_minimum_is_exact_for_two_rounding_steps(self):
        policy = dict(POLICY, shares_bps=accounts(3333, 3333, 3334))
        for pledge in (1, 1799, 5000, 9999):
            model = scenario(phase(pledge=pledge, costs=accounts(2, 4, 1)))
            threshold = simulate(policy, model)["periods"][0]["minimum_transactions"]
            for n, first in ((threshold - 1, 1), (threshold, None)):
                model["phases"][0]["transactions"] = n
                self.assertEqual(simulate(policy, model)["first_shortfall_period"], first)

    def test_unreachable_or_already_covered(self):
        policy = dict(POLICY, shares_bps=accounts(7000, 3000, 0))
        r = simulate(policy, scenario(phase(costs=accounts(0, 0, 1)), phase()))
        self.assertIsNone(r["periods"][0]["minimum_transactions"])
        self.assertEqual(r["periods"][1]["minimum_transactions"], 0)
        r = simulate(POLICY, scenario(phase(costs=accounts(1)), opening=accounts(0, SUPPLY)))
        self.assertIsNone(r["periods"][0]["minimum_transactions"])

    def test_supply_tracks_locked_reserves_but_allows_later_reuse(self):
        # One full batch fits. The next cannot reuse the previous archive fee.
        batch = phase(tx=1, pledge=0, funding=accounts(SUPPLY - 15), costs=accounts(SUPPLY - 15))
        self.assertTrue(simulate(POLICY, scenario(batch))["conserved"])
        with self.assertRaises(ValueError):
            simulate(POLICY, scenario(batch, batch))
        second = dict(batch, funding=accounts(SUPPLY - 17))
        self.assertEqual(simulate(POLICY, scenario(batch, second))["archive_locked"], 4)
        with self.assertRaises(ValueError):
            simulate(POLICY, scenario(phase(), opening=accounts(SUPPLY, 1)))

    def test_policy_validation(self):
        validate_policy(dict(POLICY, minimum_service=10**21 - 5))
        for change in (dict(minimum_service=10**21 - 4),
                       dict(minimum_archive=1, minimum_work_author=1, minimum_service=1),
                       dict(minimum_service=0), dict(minimum_archive=0), dict(minimum_work_author=0),
                       dict(minimum_archive=-1), dict(minimum_service=True),
                       dict(minimum_work_author=1.0), dict(mint=1),
                       dict(shares_bps=accounts(5000, 5001)), dict(shares_bps={"validators": 10000})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_policy(dict(POLICY, **change))

    def test_existing_reserves_and_net_issued_supply(self):
        model = dict(scenario(phase(tx=1, pledge=0)), available_supply=18, existing_locked=3)
        r = simulate(POLICY, model)
        self.assertEqual(r["existing_locked"], 3)
        self.assertEqual(r["archive_locked"], 2)
        self.assertEqual(r["available_supply"], 18)
        self.assertEqual(r["total_fees"], 15)
        for change in (dict(existing_locked=4), dict(existing_locked=-1),
                       dict(existing_locked=19), dict(existing_locked=0.0),
                       dict(available_supply=SUPPLY + 1), dict(available_supply=True),
                       dict(opening=accounts(16)), dict(phases=[phase(2, tx=1, pledge=0)])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                simulate(POLICY, dict(model, **change))
        empty = simulate(POLICY, dict(scenario(phase()), available_supply=0))
        self.assertEqual(empty["archive_locked"], 0)

    def test_scenarios_are_strict(self):
        for model in (None, scenario(), dict(scenario(phase()), reward=1),
                      scenario(phase(tx=-1)), scenario(phase(tx=False)), scenario(phase(tx=1.0)),
                      scenario(phase(pledge=10001)), scenario(phase(growth=-1)),
                      scenario(phase(0)), scenario(phase(100001)), scenario(dict(phase(), tax=0)),
                      scenario(phase(funding=accounts(-2))), scenario(phase(costs=accounts(1.5))),
                      scenario(phase(), opening=dict(accounts(), other=1))):
            with self.subTest(model=model), self.assertRaises(ValueError):
                simulate(POLICY, model)


if __name__ == "__main__":
    unittest.main()
