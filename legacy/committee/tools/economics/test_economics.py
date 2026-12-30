"""Offline fixtures only. Generated test business keys never leave the temporary directory."""

import contextlib
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from economics import MAX_MONETARY_FEE, MINIMA, REWARD, main, plan
from pilot import pilot
from records import ATOMS, CAP, amount, parse

ROOT = Path(__file__).resolve().parent


def sample(name):
    return parse((ROOT / f"example-{name}.json").read_bytes())


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc = main([str(a) for a in args])
    return rc, out.getvalue()


class Fees(unittest.TestCase):
    def setUp(self):
        self.p = sample("plan")

    def test_exact_minima_and_balanced_ledger(self):
        report, policy, _ = plan(self.p)
        self.assertEqual([policy[k] for k in MINIMA], [str(v * 10**18) for v in (116, 2, 10)])
        self.assertEqual(report["mint_subsidy_in_operating_budget_atoms"], "0")
        self.assertEqual(report["funding_gaps"], [])
        r = report["scenarios"]["low_volume_and_price"]
        self.assertEqual(int(r["fees_atoms"]), int(report["total_fee_atoms"]) * r["payments"])
        self.assertEqual(r["service_cash"]["estimated_units"], "1160000")
        self.assertEqual(r["new_archive_locked"]["estimated_units"], "100000")
        self.assertEqual(r["prior_author_pool"]["estimated_units"], "20000")
        self.assertEqual(report["archive_settlement"]["ordinary_same_rate_topup_for_one_atom_payout"],
                         str(118*10**18+1))

    def test_prepaid_cost_is_cash_not_a_payment_receipt(self):
        r = plan(self.p)[0]
        archive = r["archive_settlement"]
        terms = archive["prepaid_terms_if_eligible"]
        self.assertEqual(terms["family"], "0"*64)
        self.assertEqual(terms["beneficiary"], "LOCAL_DOMAIN")
        self.assertEqual(terms["components"], "EXACT_CONTRACT_BALANCE_VECTOR")
        self.assertEqual(terms["required_policies"], ["archive_owner", "archive_custodians"])
        self.assertEqual(terms["single_output_to"], "archive_custodians")
        self.assertEqual(terms["amount"], "FULL_POSITIVE_CONTRACT_BALANCE")
        self.assertEqual(terms["fees"], [])
        self.assertEqual(terms["new_archive_lock_atoms"], "0")
        self.assertEqual(archive["native_receipt"], "NOT_CHECKED")
        self.assertIsNone(archive["paid_atoms"])
        self.assertEqual(archive["operating_cash_credit_atoms"], "0")
        for row in r["scenarios"].values():
            self.assertEqual(int(row["prepaid_handling_in_service_units"]), row["payments"])
            self.assertEqual(int(row["service_cash"]["budget_units"]), 1100000 + 6*row["payments"])

    def test_prepaid_fixed_processing_also_counts_before_launch(self):
        self.p["archive_settlement"].update(fixed="10000", per_payment="0")
        r = plan(self.p)[0]
        self.assertEqual(r["startup"]["settlement_fixed_in_service_units"], "30000")
        self.assertEqual(r["startup"]["shortfall_units"], "30000")
        self.assertEqual(r["scenarios"]["low_volume_and_price"]["service_cash"]["budget_units"], "1160000")
        self.assertIn("STARTUP_CASH_SHORTFALL", r["funding_gaps"])

    def test_ordinary_mode_preserves_legacy_processing(self):
        del self.p["archive_settlement"]
        legacy = plan(self.p)[0]
        self.assertEqual(legacy, plan(dict(self.p, archive_settlement={"path":"ordinary_fees"}))[0])
        self.assertIsNone(legacy["archive_settlement"]["prepaid_terms_if_eligible"])
        self.assertEqual(legacy["scenarios"]["low_volume_and_price"]["service_cash"]["budget_units"], "1150000")

    def test_unpriced_processing_is_never_treated_as_free(self):
        self.p["archive_settlement"].update(per_payment="0")
        with self.assertRaises(ValueError):
            plan(self.p)
        r = plan(dict(self.p, archive_settlement={"path":"unpriced"}))[0]
        self.assertIn("ARCHIVE_SETTLEMENT_UNPRICED", r["funding_gaps"])
        self.assertIsNone(r["scenarios"]["base"]["prepaid_handling_in_service_units"])
        self.assertIsNone(r["archive_settlement"]["paid_atoms"])

    def test_forbids_declaring_settlement_or_alternate_recipient(self):
        for field in ("paid_atoms", "custodians", "fees", "family", "amount"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                plan(dict(self.p, archive_settlement={**self.p["archive_settlement"], field:"1"}))


    def test_round_up_and_recheck(self):
        self.p["floor_units_per_rld"] = "999983"
        self.p["costs"]["service"]["fixed"] = "1000001"
        self.p["startup"]["committed_cash_units"] = "4000003"
        report, policy, _ = plan(self.p)
        self.assertEqual(report["funding_gaps"], [])
        fee = int(policy["minimum_service"])
        self.assertLess((fee - 1) * 999983 * 10000, 1160001 * ATOMS)
        self.assertGreaterEqual(fee * 999983 * 10000, 1160001 * ATOMS)
        policy["minimum_service"] = str(fee-1)
        self.assertIn("low_volume_and_price.service_cash.shortfall", plan(self.p, policy)[0]["funding_gaps"])

    def test_poor_liquidity_and_separate_startup(self):
        self.p["startup"]["committed_cash_units"] = "3999999"
        report = plan(self.p)[0]
        self.assertEqual(report["startup"]["shortfall_units"], "1")
        self.assertIn("STARTUP_CASH_SHORTFALL", report["funding_gaps"])
        self.assertEqual(report["scenarios"]["no_exchange"]["service_cash"]["shortfall_units"], "1700000")

    def test_legacy_shortage_cannot_borrow_fresh_locks(self):
        self.p["legacy_reserve"] = {"locked_atoms": str(ATOMS), "obligations_units": "1000001"}
        report, policy, _ = plan(self.p)
        policy["minimum_archive"] = str(30 * 10**18)
        self.assertIn("low_volume_and_price.unfunded_previous_contracts", plan(self.p, policy)[0]["funding_gaps"])
        self.assertEqual(report["scenarios"]["low_volume_and_price"]["legacy_archive_shortfall_units"], "1")

    def test_locked_and_author_funds_not_service_cash(self):
        policy = plan(self.p)[1]
        policy.update(minimum_service="1", minimum_work_author=str(130 * 10**18))
        self.assertIn("low_volume_and_price.service_cash.shortfall", plan(self.p, policy)[0]["funding_gaps"])

    def test_actual_minimums_rechecked_by_cli(self):
        policy = plan(self.p)[1]
        policy.update(dict.fromkeys(MINIMA, "1"))
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "minima.json"
            path.write_text(json.dumps(policy))
            rc, out = run("plan", ROOT / "example-plan.json", "--policy-in", path)
            self.assertEqual(rc, 2)
            r = json.loads(out)
            self.assertEqual(r["total_fee_atoms"], "3")
            self.assertEqual(len(r["funding_gaps"]), 7)
            self.assertIn("RESEARCH_ONLY_THREE_ATOM_MINIMUM", r["funding_gaps"])
            self.assertIsNone(r["example_two_payments_atoms"])

    def test_just_affordable_and_one_atom_too_high(self):
        self.p["max_fee_atoms"] = str(CAP)
        policy = plan(self.p)[1]
        policy["minimum_service"] = str(MAX_MONETARY_FEE - int(policy["minimum_archive"])
                                        - int(policy["minimum_work_author"]))
        report = plan(self.p, policy)[0]
        self.assertEqual(report["funding_gaps"], [])
        example = {k:int(v) for k, v in report["example_two_payments_atoms"].items()}
        self.assertEqual(example["first_change"], REWARD - 2*MAX_MONETARY_FEE - 1)
        self.assertEqual(report["minimum_fee_sets_per_reward"], "1000")
        self.assertEqual(example["first_recipient"] + example["fee_each"] + example["first_change"], REWARD)
        self.assertEqual(example["second_recipient"] + example["fee_each"], example["first_recipient"])
        policy["minimum_service"] = str(int(policy["minimum_service"]) + 1)
        too_high = plan(self.p, policy)[0]
        self.assertIn("MINIMA_EXCEED_MONETARY_FEE_CEILING", too_high["funding_gaps"])
        self.assertEqual(too_high["minimum_fee_sets_per_reward"], "999")
        self.assertIsNone(too_high["example_two_payments_atoms"])

    def test_lowest_draft_is_above_research_default(self):
        self.p.update(units_per_rld=str(CAP), floor_units_per_rld=str(CAP))
        report = plan(self.p)[0]
        self.assertEqual(report["total_fee_atoms"], "4")
        self.assertEqual(report["required_minima_atoms"]["minimum_service"], "2")
        self.assertEqual(report["funding_gaps"], [])

    def test_reward_budget_matches_protocol(self):
        self.assertEqual(REWARD * 4096 * 1000000, CAP)
        source = ROOT.parents[1] / "crates" / "protocol" / "src" / "lib.rs"
        self.assertEqual(MAX_MONETARY_FEE * 1000, REWARD)
        self.assertEqual(REWARD, ATOMS)
        self.assertIn("pub const MAX_MONETARY_FEE: u128 = REWARD / 1_000;", source.read_text())

    def test_decimal_cap_and_incompatible_records(self):
        self.assertEqual(len(str(CAP)), 34)
        self.assertEqual(amount(str(CAP), "cap"), CAP)
        self.assertEqual(amount(str(CAP - 1), "cap"), CAP - 1)
        with self.assertRaises(ValueError):
            amount(str(CAP + 1), "cap")
        for tool, name in ((plan, "plan"), (pilot, "pilot")):
            record = sample(name)
            with self.assertRaises(ValueError):
                tool(dict(record, format=record["format"].replace("-v2", "-v1")))
            for key in record["monetary_terms"]:
                bad = {**record["monetary_terms"], key: "1"}
                with self.assertRaises(ValueError):
                    tool(dict(record, monetary_terms=bad))
            del record["monetary_terms"]
            with self.assertRaises(ValueError):
                tool(record)

    def test_break_even_thresholds_use_service_invoices_only(self):
        report, policy, _ = plan(self.p)
        self.assertEqual(report["minimum_fee_sets_per_reward"], "7812")
        for key, expected in (("base", 4868), ("low_volume_and_price", 10000),
                              ("low_volume_half_floor", 21154), ("no_exchange", None)):
            scenario = report["scenarios"][key]
            ledger = scenario["service_cash"]
            per = int(policy["minimum_service"])
            value = int(scenario["units_per_rld"])
            n = scenario["payments"]
            floor = int(ledger["break_even_units_per_rld"])
            self.assertGreaterEqual(n * per * floor // ATOMS, int(ledger["budget_units"]))
            self.assertLess(n * per * (floor-1) // ATOMS, int(ledger["budget_units"]))
            if expected is None:
                self.assertIsNone(ledger["break_even_payments"])
            else:
                self.assertEqual(int(ledger["break_even_payments"]), expected)
                for volume in (expected-1, expected):
                    revenue = volume * per * value // ATOMS
                    self.assertEqual(revenue >= 1100000 + 6*volume, volume == expected)
        stress = report["scenarios"]["low_volume_half_floor"]
        self.assertEqual(stress["service_cash"]["shortfall_units"], "580000")

    def test_no_volume_can_overcome_negative_or_zero_unit_margin_and_fixed_costs(self):
        policy = plan(self.p)[1]
        for fee in (6*10**18-1, 6*10**18):
            policy["minimum_service"] = str(fee)
            row = plan(self.p, policy)[0]["scenarios"]["low_volume_and_price"]
            self.assertIsNone(row["service_cash"]["break_even_payments"])
        for role in ("service", "archive_cash"):
            self.p["costs"][role]["fixed"] = "0"
        row = plan(self.p, policy)[0]["scenarios"]["low_volume_and_price"]
        self.assertEqual(row["service_cash"]["break_even_payments"], "1")

    def test_scale_only_changes_denomination(self):
        # Doubling all fee amounts and halving each conversion assumption
        # leaves per-role budgets, receipts, deficits and volume thresholds unchanged.
        before, policy, _ = plan(self.p)
        self.p.update(units_per_rld="1000000", floor_units_per_rld="500000",
                      max_fee_atoms=str(int(self.p["max_fee_atoms"]) * 2))
        for name in MINIMA:
            policy[name] = str(2 * int(policy[name]))
        after = plan(self.p, policy)[0]
        self.assertEqual(after["funding_gaps"], [])
        for name, old in before["scenarios"].items():
            new = after["scenarios"][name]
            for role in ("service_cash", "new_archive_locked", "prior_author_pool"):
                for key in ("budget_units", "estimated_units", "shortfall_units"):
                    self.assertEqual(old[role][key], new[role][key])
            self.assertEqual(old["service_cash"]["break_even_payments"],
                             new["service_cash"]["break_even_payments"])

    def test_bad_amounts_and_recipients(self):
        for invalid in ("01", "0", "-1", str(CAP+1), True, 1, "1e9"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                plan(self.p, dict(plan(self.p)[1], minimum_service=invalid))
        with self.assertRaises(ValueError):
            plan(self.p, dict(plan(self.p)[1], service_owner=self.p["owners"]["archive_owner"]))
        with self.assertRaises(ValueError):
            plan(self.p, dict(plan(self.p)[1], minimum_service=str(CAP)))
        with self.assertRaises(ValueError):
            plan(self.p, dict(plan(self.p)[1], extra_key=True))
        with self.assertRaises(ValueError):
            plan(dict(self.p, low_payments=0))

    def test_sorted_threshold_owners(self):
        owner = self.p["owners"]["archive_owner"]
        owner["keys"] = ["2"*64, "4"*64]
        owner["threshold"] = 2
        plan(self.p)
        for keys in (["4"*64,"2"*64], ["2"*64]*2, ["0"*64, "2"*64], ["2"*64], []):
            owner["keys"] = keys
            with self.assertRaises(ValueError):
                plan(self.p)

    def test_threshold_cannot_be_boolean(self):
        self.p["owners"]["service_owner"]["threshold"] = True
        with self.assertRaises(ValueError):
            plan(self.p)

    def test_price_cap_and_archive_supply(self):
        self.p.update(max_fee_atoms="1", legacy_reserve={"locked_atoms":str(CAP),"obligations_units":"0"})
        flags = plan(self.p)[0]["funding_gaps"]
        self.assertIn("FEE_EXCEEDS_USER_CEILING", flags)
        self.assertIn("base.archive_above_supply_cap", flags)

    def test_strict_input(self):
        for raw in (b'{"a":0,"a":1}', b'0.1', b'1e2', b'NaN', b'Infinity', b'-Infinity'):
            with self.assertRaises(ValueError):
                parse(raw)


class Parallel(unittest.TestCase):
    def setUp(self):
        self.b = sample("pilot")
        self.c = self.b["cycles"][0]
        self.orders = self.c["orders"]

    def test_zero_inflation_and_period_carry(self):
        r, roles, sources = pilot(self.b)
        self.assertEqual(len(roles), 4)
        self.assertEqual(len(sources), 12)
        self.assertEqual(r["review_flags"], [])
        for i, c in enumerate(r["cycles"], 1):
            self.assertEqual(c["respend_bps"], 4000)
            self.assertEqual(c["full_cost_atoms"], "33")
            self.assertEqual(c["fees_atoms"], "12")
            self.assertEqual(c["refusal_count_bps"], 2500)
            self.assertEqual(sum(map(int, c["closing_atoms"].values())), 6000 - i*12)

    def test_actual_fees_are_not_capped_like_minima(self):
        self.orders[0]["fee_atoms"] = "3"
        with self.assertRaises(ValueError):
            pilot(self.b)
        self.orders[0]["fee_atoms"] = str(MAX_MONETARY_FEE + 1)
        self.b["opening_atoms"]["SampleA"] = str(REWARD)
        self.assertEqual(pilot(self.b)[0]["cycles"][0]["fees_atoms"], str(MAX_MONETARY_FEE + 9))

    def test_multiple_complete_consecutive_cycles(self):
        with self.assertRaises(ValueError):
            pilot(dict(self.b, cycles=self.b["cycles"][:2]))
        self.c["end"] = "2026-02-02"
        with self.assertRaises(ValueError):
            pilot(self.b)

    def test_replayed_order_and_unfunded_purchases(self):
        self.b["cycles"][2]["orders"][2]["id"] = self.orders[0]["id"]
        with self.assertRaises(ValueError):
            pilot(self.b)
        with self.assertRaises(ValueError):
            pilot(dict(sample("pilot"), opening_atoms=dict.fromkeys(self.b["opening_atoms"], "0")))

    def test_respend_is_causal_and_owned(self):
        for source, value in (("order12","30"), ("order10","101"), ("order20","1")):
            self.orders[1]["reuse"] = {source:value}
            with self.assertRaises(ValueError):
                pilot(self.b)
        self.orders[1]["reuse"] = {}
        self.orders[2]["reuse"] = {"order10":"5"}
        with self.assertRaises(ValueError):
            pilot(self.b)

    def test_same_receipt_cannot_be_used_twice(self):
        self.orders.append(dict(self.orders[1], id="again", date="2026-01-04"))
        with self.assertRaises(ValueError):
            pilot(self.b)

    def test_subsidy_refunds_and_zero_receipts(self):
        self.orders[0].update(refund_atoms="10", subsidy_atoms="30")
        r = pilot(self.b)[0]
        self.assertEqual(r["cycles"][0]["net_income_atoms"], "260")
        self.assertIn("SUBSIDIZED_ORDERS", r["review_flags"])
        for o in self.orders:
            o.update(refund_atoms="100", subsidy_atoms="0", reuse={})
        r = pilot(self.b)[0]
        self.assertIn("ZERO_ELIGIBLE_INCOME", r["review_flags"])
        self.assertIsNone(r["cycles"][0]["respend_bps"])

    def test_alternative_offline_benefit_with_evidence_required(self):
        for cycle in self.b["cycles"]:
            for o in cycle["orders"]:
                o.update(baseline_atoms="0", extra_offline_margin_atoms="11")
        self.assertEqual(len(pilot(self.b)[0]["routes_with_modelled_benefit"]), 3)
        self.orders[0]["extra_offline_margin_atoms"] = "101"
        with self.assertRaises(ValueError):
            pilot(self.b)

    def test_no_modelled_improvement_or_incomplete_cost(self):
        for cycle in self.b["cycles"]:
            for o in cycle["orders"]:
                o["baseline_atoms"] = "10"
        self.assertIn("NO_ROUTE_COST_OR_OFFLINE_BENEFIT", pilot(self.b)[0]["review_flags"])
        del self.orders[0]["cost_atoms"]["labor"]
        with self.assertRaises(ValueError):
            pilot(self.b)


class Attestation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "package"
        self.roster = self.root / "roster.json"
        self.file = self.bundle / "record.json"
        self.output = self.root / "policy.json"
        (self.bundle / "evidence").mkdir(parents=True)

    def source(self, name):
        data = ("synthetic offline test " + name).encode()
        h = hashlib.sha256(data).hexdigest()
        (self.bundle / "evidence" / h).write_bytes(data)
        return h

    def public(self, name):
        key = self.root / (name + ".pem")
        subprocess.run(["openssl","genpkey","-algorithm","Ed25519","-out",key], check=True)
        return subprocess.check_output(["openssl","pkey","-in",key,"-pubout","-outform","DER"])[-32:].hex()

    def attest(self, obj, roles):
        self.file.write_bytes(json.dumps(obj).encode())
        signers = {}
        for role in roles:
            signers[role] = {"controller":role, "public_key":self.public(role)}
            subprocess.run(["openssl","pkeyutl","-sign","-rawin","-inkey",self.root / (role+".pem"),
                            "-in",self.file,"-out", self.bundle / (role+".sig")], check=True)
        roster = {"format":"rld-business-roster-v1","domain":obj["domain"],"signers":signers}
        if "owners" in obj:
            roster["authorized_owners"] = obj["owners"]
        self.roster.write_text(json.dumps(roster))

    def make_plan(self):
        p = sample("plan")
        p.update(mode="documented", domain="SyntheticDomain", cost_evidence=self.source("cost"), authority_evidence=self.source("authority"))
        p["archive_settlement"]["evidence"] = self.source("prepaid_processing")
        for name in p["owners"]:
            p["owners"][name]["keys"] = [self.public(name)]
        self.attest(p, ("operator", "reviewer"))
        return p

    def execute(self, command, *args):
        return run(command, self.file, "--roster", self.roster, *args)

    def test_example_never_exports(self):
        self.assertEqual(run("plan", ROOT / "example-plan.json", "--policy-out", self.output)[0], 1)
        self.assertFalse(self.output.exists())
        self.file.write_text(json.dumps(dict(sample("plan"), mode="documented")))
        self.assertEqual(run("plan", self.file)[0], 1)
        self.assertEqual(run("pilot", ROOT / "example-pilot.json", "--roster", self.roster)[0], 1)

    def test_reviewed_input_produces_exact_policy_once(self):
        p = self.make_plan()
        rc, output = self.execute("plan","--policy-out",self.output)
        self.assertEqual(rc, 0, output)
        self.assertEqual(json.loads(output)["acceptance"], "NOT_ASSESSED")
        self.assertEqual(parse(self.output.read_bytes()), plan(p)[1])
        self.assertEqual(json.loads(output)["canonical_policy_sha256"],
                         hashlib.sha256(self.output.read_bytes()).hexdigest())
        self.assertEqual(self.execute("plan","--policy-out",self.output)[0], 1)
        self.assertEqual(self.execute("plan","--policy-in",self.output)[0], 0)

    def test_signed_plan_requires_distinct_prepaid_cost_evidence(self):
        p = self.make_plan()
        rc, out = self.execute("plan")
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["attestations"]["evidence_files"], 3)
        self.assertIsNone(json.loads(out)["archive_settlement"]["paid_atoms"])
        (self.bundle / "evidence" / p["archive_settlement"]["evidence"]).unlink()
        self.assertEqual(self.execute("plan", "--policy-out", self.output)[0], 1)
        p["archive_settlement"]["evidence"] = p["cost_evidence"]
        self.attest(p, ("operator", "reviewer"))
        self.assertEqual(self.execute("plan", "--policy-out", self.output)[0], 1)
        p["archive_settlement"] = {"path":"unpriced"}
        self.attest(p, ("operator", "reviewer"))
        self.assertEqual(self.execute("plan", "--policy-out", self.output)[0], 1)
        self.assertFalse(self.output.exists())

    def test_no_export_above_protocol_minimum_fee_ceiling(self):
        p = self.make_plan()
        p["max_fee_atoms"] = str(CAP)
        p["floor_units_per_rld"] = "10000"
        self.attest(p, ("operator", "reviewer"))
        self.assertEqual(self.execute("plan", "--policy-out", self.output)[0], 1)
        self.assertFalse(self.output.exists())

    def test_rejects_unapproved_domain_and_owner(self):
        self.make_plan()
        r = parse(self.roster.read_bytes())
        self.roster.write_text(json.dumps(dict(r, domain="Elsewhere")))
        self.assertEqual(self.execute("plan")[0], 1)
        r["authorized_owners"]["archive_owner"] = r["authorized_owners"]["service_owner"]
        self.roster.write_text(json.dumps(r))
        self.assertEqual(self.execute("plan")[0], 1)

    def test_rejects_tamper_and_missing_evidence(self):
        p = self.make_plan()
        raw = self.file.read_bytes()
        self.file.write_bytes(raw+b" ")
        self.assertEqual(self.execute("plan")[0], 1)
        self.file.write_bytes(raw)
        (self.bundle / "evidence" / p["cost_evidence"]).write_bytes(b"wrong")
        self.assertEqual(self.execute("plan")[0], 1)
        (self.bundle / "reviewer.sig").unlink()
        self.assertEqual(self.execute("plan")[0], 1)

    def test_no_shared_control_or_untrusted_embedded_roster(self):
        self.make_plan()
        embedded = self.bundle / "roster.json"
        embedded.write_bytes(self.roster.read_bytes())
        self.assertEqual(run("plan", self.file, "--roster", embedded)[0], 1)
        r = parse(self.roster.read_bytes())
        r["signers"]["reviewer"]["controller"] = "Operator"
        self.roster.write_text(json.dumps(r))
        self.assertEqual(self.execute("plan")[0], 1)

    def test_pilot_needs_every_participant_and_reviewer(self):
        b = parse(json.dumps(sample("pilot")).replace("Sample", "Synthetic").encode())
        b["mode"] = "documented"
        for c in b["cycles"]:
            c["evidence"] = self.source(c["start"])
            for o in c["orders"]:
                o["evidence"] = self.source(o["id"])
        self.attest(b, (*b["opening_atoms"], "reviewer"))
        rc, output = self.execute("pilot")
        self.assertEqual(rc, 0, output)
        self.assertEqual(json.loads(output)["adoption"], "NOT_ESTABLISHED")
        (self.bundle / "SyntheticB.sig").unlink()
        self.assertEqual(self.execute("pilot")[0], 1)


if __name__ == "__main__":
    unittest.main()
