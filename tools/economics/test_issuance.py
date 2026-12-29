"""Deterministic boundary and accounting regressions, with no work evaluations."""

import json
import re
import unittest
from dataclasses import asdict
from pathlib import Path

import issuance as m


class Boundaries(unittest.TestCase):
    def test_profile_constants_track_rust(self):
        root = Path(__file__).resolve().parents[2] / "crates" / "protocol" / "src"
        source = (root / "lib.rs").read_text() + (root / "work.rs").read_text()
        for key in ("ROOTS", "SLOTS", "ATOMS", "WINDOW", "TARGET", "MAX_WEIGHT"):
            matched = re.search(r"const " + key + r": u\d+\s*=\s*([\d_]+);", source)
            self.assertIsNotNone(matched)
            self.assertEqual(int(matched[1]), getattr(m, key))
        self.assertIn("pub const REWARD: u128 = ATOMS;", source)
        self.assertIn("pub const CAP: u128 = ROOTS as u128 * SLOTS as u128 * REWARD;", source)
        self.assertEqual(m.REWARD, m.ATOMS)
        self.assertEqual(m.CAP, m.REWARD * m.ROOTS * m.SLOTS)
        self.assertEqual(m.CAP, 4_096_000_000 * m.ATOMS)
        self.assertLess(m.CAP, 2**128)

    def test_first_and_last_slot(self):
        self.assertEqual(m.opened_by(m.START - 1), 0)
        self.assertEqual(m.opened_by(m.START), 1)
        self.assertEqual(m.opens_at(4095, 0), m.START + 4095)
        self.assertEqual(m.opens_at(0, 1), m.START + 4096)
        end = m.opens_at(4095, 999999)
        self.assertEqual(end - m.START, 4_095_999_999)
        self.assertEqual(m.opened_by(end - 1), m.TOTAL - 1)
        self.assertEqual(m.opened_by(end), m.TOTAL)
        self.assertEqual(m.opened_by(m.LIMIT), m.TOTAL)
        self.assertEqual(m.money(m.TOTAL)["rld"], "4096000000")

    def test_unissued_slots_do_not_credit_balances(self):
        self.assertEqual(m.schedule()["genesis_issuance"], m.money(0))
        self.assertEqual(m.schedule()["global_budget"], m.money(m.TOTAL))
        self.assertEqual(m.supply(1, 0)["issued"]["rld"], "0")
        self.assertEqual(m.supply(m.TOTAL, 0)["open_unused"], m.money(m.TOTAL))
        for opened, issued in ((0, 1), (m.TOTAL + 1, 1), (1, -1), (1, True), (1.0, 0)):
            with self.assertRaises(ValueError):
                m.supply(opened, issued)

    def test_boundaries_reject_invalid_positions(self):
        for r,s,t in ((4096,0,0), (0,1000000,0), (-1,0,0), (0,-1,0), (1,0,m.LIMIT)):
            with self.subTest(r=r,s=s,t=t), self.assertRaises(ValueError):
                m.opens_at(r,s,t)
        for n in (0, -1, 1_000_001):
            with self.assertRaises(ValueError):
                m.simulate(n,(1,))
        with self.assertRaises(ValueError):
            m.simulate(1,(1,1,1))

    def test_exact_horizons(self):
        results = m.schedule()["exclusive_horizons"]
        self.assertEqual([r["rld"] for r in results],
                         ["31536000", "315360000", "1261440000", "3153600000", "4096000000"])
        for row in results:
            self.assertEqual(int(row["atoms"]), min(m.TOTAL, row["years"] * m.YEAR) * m.REWARD)
            self.assertEqual(row["slots_at_anniversary_inclusive"], min(m.TOTAL, row["slots"]+1))

    def test_first_window_restore_and_adjustment(self):
        p = m.Pace()
        for i in range(127):
            p.advance(m.START+i)
        self.assertEqual((p.count,p.weight,p.epoch), (127,1,0))
        p = m.Pace(**json.loads(json.dumps(asdict(p))))
        p.advance(m.START+127)
        self.assertEqual((p.count,p.weight,p.epoch), (0,2,1))
        self.assertEqual(p.gate(p.last, m.START, p.last, 0), "stale_window")
        for i in range(1,129):
            p.advance(m.START+127+4*i)
        self.assertEqual((p.weight,p.epoch), (1,2))

    def test_round_half_up_and_clamps(self):
        for delta, expected in ((127, 6), (128, 6), (256, 3), (512, 2), (2000, 2)):
            p = m.Pace(m.START, m.START, 127, 3)
            p.advance(m.START+delta)
            self.assertEqual(p.weight, expected)
        self.assertEqual(m.probes()["one_second_window_weights"],
                         [2,4,8,16,32,64,128,256,256,256])

    def test_hourly_decay_is_not_a_balance_credit(self):
        p = m.Pace(m.START, m.START, 17, 256)
        self.assertEqual([p.effective(m.START+s) for s in (3599,3600,7199,7200,28799,28800)],
                         [256,128,128,64,2,1])
        self.assertEqual((p.count, p.weight), (17,256))
        p.advance(m.START+28800)
        self.assertEqual((p.count, p.weight), (18,1))

    def test_time_orders_and_non_decreasing_high_water(self):
        p = m.Pace(m.START+100, m.START+256, 5, 4)
        now = p.last
        self.assertEqual(p.gate(now, now, now-1, 0), "future_at_voter")
        self.assertEqual(p.gate(now-1, now, now, 0), "slot_not_open")
        self.assertEqual(p.gate(now-120, m.START, now, 0), "time_and_window_only_ok")
        self.assertEqual(p.gate(now-121, m.START, now, 0), "older_than_120s")
        self.assertEqual(p.gate(m.START, m.START, now, 0), "before_window")
        p.advance(now-120)
        self.assertEqual(p.last, now)
        self.assertEqual(m.probes()["open_slots_at_utc_offset_255_with_skew"],
                         {"-1":255,"0":256,"1":257})


class ScenarioRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = m.report()
        cls.scenarios = cls.report["scenarios"]

    def test_100000_openings_each(self):
        self.assertEqual(self.report["events_per_scenario"], 100_000)
        self.assertEqual(self.report["acceptance"], "NOT_ASSESSED")
        self.assertEqual(len(self.scenarios), 7)
        for row in self.scenarios.values():
            count = row["issued"]["slots"]
            self.assertEqual(count + row["end_backlog"], 100_000)
            self.assertEqual(row["open_unused"], m.money(100_000 - count))
            self.assertEqual(row["unopened"], m.money(m.TOTAL - 100_000))
            self.assertEqual(sum(int(row[key]["atoms"]) for key in
                                 ("issued", "open_unused", "unopened")), m.CAP)
            self.assertEqual(sum(row["by_domain"]), count)
            self.assertEqual(int(row["issued"]["atoms"]), count * m.REWARD)

    def test_single_and_per_domain_rates(self):
        rows = self.scenarios
        self.assertEqual(rows["low"]["issued"]["slots"], 6250)
        self.assertEqual(rows["high"]["issued"]["slots"], 100000)
        self.assertEqual(rows["one_domain"]["issued"]["slots"], 50064)
        self.assertEqual(rows["four_balanced"]["by_domain"], [25000,24999,24999,24999])
        self.assertEqual(rows["four_uneven"]["by_domain"], [6250,24999,24999,24999])
        self.assertEqual(rows["four_one_offline"]["by_domain"][0], 0)
        for key in ("one_domain", "four_balanced", "four_uneven", "four_one_offline"):
            self.assertEqual(sum(rows[key]["rates_in_sixteenths"]), m.SCALE)

    def test_long_outage_recovery_preserves_original_release_bound(self):
        row = self.scenarios["high_with_outage"]
        self.assertEqual(row["peak_backlog"], 28800)
        self.assertEqual(row["restart"]["saved_pace"]["weight"], 256)
        self.assertEqual(row["restart"]["first_effective_weight"], 1)
        self.assertEqual(row["restart"]["first_tick_accepted"], 384)
        self.assertEqual(row["restart"]["caught_up_offset"], 58623)
        self.assertEqual(row["issued"], self.scenarios["high"]["issued"])

    def test_no_unconfirmed_credit(self):
        self.assertEqual(m.simulate(5000,(0,))["issued"]["atoms"], "0")
        self.assertEqual(m.simulate(15,(1,))["issued"]["slots"], 0)
        self.assertEqual(m.simulate(16,(1,))["issued"]["slots"], 1)
        self.assertEqual(m.simulate(100,(16,), (0, 20, 100))["issued"]["slots"], 20)

    def test_seed_and_concentration(self):
        samples = self.report["allocation_on_high_scenario"]
        self.assertEqual(samples["equal"]["counts"], [24906,24999,25068,25027])
        self.assertEqual(samples["unequal"]["counts"], [75056,8370,8225,8349])
        self.assertLess(samples["equal"]["hhi_floor"], samples["unequal"]["hhi_floor"])
        for row in samples.values():
            self.assertEqual(sum(map(int, row["awards_atoms"])), 100000 * m.REWARD)
            self.assertEqual(row, m.allocation(100000,row["assumed_shares"],self.report["seed"]))
            self.assertNotEqual(row, m.allocation(100000,row["assumed_shares"],0))


if __name__ == "__main__":
    unittest.main()
