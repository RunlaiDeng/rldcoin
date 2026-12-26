"""Synthetic, zero-value tests for the local C06 observation analyzer."""
import copy
import io
import json
import unittest

import c06_observations as c06


def example():
    ns = c06.SECOND
    ids = ["a", "b", "c", "d"]
    day = {
        "schema": c06.SCHEMA, "source_kind": "synthetic",
        "run_ref": "synthetic-1", "clock_ref": "one-test-observer",
        "applications_ref": "synthetic-arrivals", "credits_ref": "synthetic-credits",
        "balance_ref": "synthetic-budget", "rtt_ref": "synthetic-rtt",
        "validator_ids": ids,
        "rtt_pairs": [{"a": a, "b": b, "samples": 2, "max_ns": 50_000_000}
                      for i, a in enumerate(ids) for b in ids[i + 1:]],
        "observed_until_ns": 1010 * ns,
        "initial_principal_atoms": str(100 * c06.ATOMS),
        "final_principal_atoms": str(50 * c06.ATOMS),
        "fees_atoms": "7",
        "applications": [], "credits": [],
    }
    for i in range(1000):
        arrived = i * ns + 1
        state = "spendable" if i < 980 else "confirmed_only"
        amount = str(c06.AMOUNT)
        day["applications"].append({"id": f"request-{i}", "scheduled_ns": i * ns,
                                    "complete_arrival_ns": arrived, "status": state,
                                    "requested_atoms": amount, "incident_codes": []})
        late = int(i >= 950)
        day["credits"].append({"id": f"credit-{i}", "application_id": f"request-{i}",
                               "confirmed_ns": arrived + ns,
                               "spendable_ns": arrived + 5 * ns + late if i < 980 else None,
                               "credited_atoms": amount})
    return day


class C06Tests(unittest.TestCase):
    def setUp(self):
        self.row = example()

    def test_exact_inclusive_deadline_and_denominator(self):
        out = c06.analyze(self.row)
        self.assertEqual((out["spendable_within_5s"], out["spendable_after_5s"]), (950, 30))
        self.assertEqual(out["statuses"]["confirmed_only"], 20)
        self.assertEqual(sum(out["statuses"].values()), 1000)
        self.assertEqual(out["target_cohort"], 1000)
        self.assertTrue(out["recorded_arithmetic_matches"])
        self.assertFalse(out["c06_accepted"])
        self.row["credits"][949]["spendable_ns"] += 1
        out = c06.analyze(self.row)
        self.assertEqual(out["spendable_within_5s"], 949)
        self.assertFalse(out["recorded_arithmetic_matches"])

    def test_source_claim_never_certifies(self):
        self.row["source_kind"] = "reported_measurement"
        out = c06.analyze(self.row)
        self.assertTrue(out["recorded_arithmetic_matches"])
        self.assertFalse(out["provenance_verified"])
        self.assertFalse(out["c06_accepted"])

    def test_rejected_timeout_error_unfinished_remain_in_cohort(self):
        for i, status in enumerate(("rejected", "timeout", "error", "unfinished"), 996):
            self.row["applications"][i]["status"] = status
        del self.row["credits"][-4:]
        self.row["final_principal_atoms"] = str(50 * c06.ATOMS + 4 * c06.AMOUNT)
        out = c06.analyze(self.row)
        self.assertEqual(out["observations"], 1000)
        self.assertTrue(all(out["statuses"][x] == 1 for x in ("rejected", "timeout", "error", "unfinished")))
        self.assertFalse(out["arithmetic_checks"]["principal_reconciles_to_50_rld"])

    def test_missing_application_cannot_be_filtered_out(self):
        self.row["applications"].pop()
        self.row["credits"].pop()
        out = c06.analyze(self.row)
        self.assertEqual(out["missing_applications"], 1)
        self.assertFalse(out["arithmetic_checks"]["recorded_cohort"])
        self.assertFalse(out["recorded_arithmetic_matches"])

    def test_incident_is_retained_even_if_late_settlement_succeeds(self):
        self.row["applications"][950]["incident_codes"] = ["timeout", "error"]
        out = c06.analyze(self.row)
        self.assertEqual(out["spendable_after_5s"], 30)
        self.assertEqual(out["statuses"]["timeout"], 0)
        self.assertEqual(out["applications_with_incident"], {"rejected": 0, "timeout": 1, "error": 1})

    def test_fast_confirmation_is_not_spendability(self):
        self.row["applications"][0]["status"] = "confirmed_only"
        self.row["credits"][0]["spendable_ns"] = None
        out = c06.analyze(self.row)
        self.assertEqual(out["spendable_within_5s"], 949)

    def test_ambiguous_duplicate_credit_is_not_counted_as_timely(self):
        repeat = copy.deepcopy(self.row["credits"][0])
        repeat["id"] = "another-credit"
        self.row["credits"].append(repeat)
        out = c06.analyze(self.row)
        self.assertEqual(out["duplicate_credit_events"], 1)
        self.assertEqual(out["spendable_within_5s"], 949)
        self.assertFalse(out["recorded_arithmetic_matches"])

    def test_repeated_credit_label_is_bad_import_not_duplicate_event(self):
        self.row["credits"].append(copy.deepcopy(self.row["credits"][0]))
        with self.assertRaisesRegex(ValueError, "repeated credit observation"):
            c06.analyze(self.row)

    def test_rtt_and_cadence_thresholds(self):
        self.row["rtt_pairs"][0]["max_ns"] += 1
        self.row["applications"][1]["scheduled_ns"] += 1
        out = c06.analyze(self.row)
        self.assertFalse(out["arithmetic_checks"]["four_validators_rtt_pairs"])
        self.assertFalse(out["arithmetic_checks"]["one_second_schedule"])

    def test_unfinished_window_is_reported(self):
        self.row["observed_until_ns"] = 1004 * c06.SECOND
        self.assertFalse(c06.analyze(self.row)["arithmetic_checks"]["complete_five_second_observation_window"])

    def test_exact_principal_units_no_fee_mixing(self):
        self.row["final_principal_atoms"] = str(50 * c06.ATOMS - 7)
        self.assertFalse(c06.analyze(self.row)["arithmetic_checks"]["principal_reconciles_to_50_rld"])
        self.row["applications"][0]["requested_atoms"] = "0.05"
        with self.assertRaisesRegex(ValueError, "decimal atoms"):
            c06.analyze(self.row)

    def test_monotonic_and_boolean_timestamps_rejected(self):
        self.row["credits"][0]["spendable_ns"] = 0
        with self.assertRaisesRegex(ValueError, "spendable_ns"):
            c06.analyze(self.row)
        self.row["applications"][0]["complete_arrival_ns"] = True
        with self.assertRaisesRegex(ValueError, "complete_arrival_ns"):
            c06.analyze(self.row)

    def test_strict_json_import(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            c06.read_payload(io.BytesIO(b'{"status":"a","status":"b"}'))
        with self.assertRaisesRegex(ValueError, "non-finite"):
            c06.read_payload(io.BytesIO(b'{"duration":NaN}'))
        with self.assertRaisesRegex(ValueError, "1 MiB"):
            c06.read_payload(io.BytesIO(b" " * (c06.MAX_BYTES + 1)))
        got = c06.read_payload(io.BytesIO(json.dumps(self.row).encode()))
        self.assertEqual(c06.analyze(got)["observations"], 1000)


if __name__ == "__main__":
    unittest.main()
