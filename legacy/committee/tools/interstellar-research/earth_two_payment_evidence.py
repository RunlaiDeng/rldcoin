#!/usr/bin/env python3
"""Offline structural review of two sanitized research-payment observations."""
import argparse
import copy
from itertools import combinations
import json
import re
import sys
import unittest

MAX_BYTES = 65_536
MAX_ATOMS = (1 << 128) - 1
MAX_HEIGHT = (1 << 64) - 1
ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")
ATOMS_PATTERN = re.compile(r"(?:0|[1-9][0-9]{0,38})\Z")
SCHEMA = "rld-research-two-payment-observations-v1"
UNAVAILABLE = (None, "unverified", "unknown")


class Incomplete(ValueError):
    pass


class Inconsistent(ValueError):
    pass


def record(value, keys, path):
    if value in UNAVAILABLE:
        raise Incomplete(f"{path} unavailable")
    if not isinstance(value, dict):
        raise Inconsistent(f"{path} is not an object")
    expected = set(keys.split())
    missing = expected - value.keys()
    if missing:
        raise Incomplete(f"{path}.{sorted(missing)[0]} missing")
    if value.keys() - expected:
        raise Inconsistent(f"{path} contains unsupported fields")
    return value


def alias(value, path):
    if value in UNAVAILABLE:
        raise Incomplete(f"{path} unavailable")
    if not isinstance(value, str) or not ID_PATTERN.fullmatch(value):
        raise Inconsistent(f"{path} is not a bounded sanitized label")
    return value


def atoms(value, path, positive=False):
    if value in UNAVAILABLE:
        raise Incomplete(f"{path} unavailable")
    if not isinstance(value, str) or not ATOMS_PATTERN.fullmatch(value):
        raise Inconsistent(f"{path} is not a canonical decimal atom string")
    amount = int(value)
    if amount > MAX_ATOMS or (positive and amount == 0):
        raise Inconsistent(f"{path} is out of range")
    return amount


def height(value, path):
    if value in UNAVAILABLE:
        raise Incomplete(f"{path} unavailable")
    if type(value) is not int or not 0 <= value <= MAX_HEIGHT:
        raise Inconsistent(f"{path} is not a bounded nonnegative integer")
    return value


def same(left, right, path):
    if left != right:
        raise Inconsistent(f"{path} does not match")


def observed(value, path):
    if value in UNAVAILABLE:
        raise Incomplete(f"{path} lacks independent observation")
    if value != "reported_independently_checked":
        raise Inconsistent(f"{path} is not an independent-observation label")


def scope(row, currency, domain, path):
    same(alias(row["currency"], f"{path}.currency"), currency, f"{path}.currency")
    same(alias(row["domain"], f"{path}.domain"), domain, f"{path}.domain")


def funds(value, path):
    row = record(value, "output owner atomic", path)
    return (
        alias(row["output"], f"{path}.output"),
        alias(row["owner"], f"{path}.owner"),
        atoms(row["atomic"], f"{path}.atomic", positive=True),
    )


def read_step(row, currency, domain, path):
    record(row, "operation currency domain queue commit input pay change fees", path)
    scope(row, currency, domain, path)
    operation = alias(row["operation"], f"{path}.operation")

    queue = record(row["queue"], "source_ref operation queued settled", f"{path}.queue")
    same(alias(queue["operation"], f"{path}.queue.operation"), operation, f"{path}.queue.operation")
    queue_ref = alias(queue["source_ref"], f"{path}.queue.source_ref")
    if queue["queued"] in UNAVAILABLE or queue["settled"] in UNAVAILABLE:
        raise Incomplete(f"{path}.queue lacks an explicit status")
    if queue["queued"] is not True or queue["settled"] is not False:
        raise Inconsistent(f"{path}.queue must be a queue-only observation")

    commit_path = f"{path}.commit"
    commit = record(row["commit"], "source_ref status operation height checkpoint", commit_path)
    if commit["status"] in UNAVAILABLE or commit["status"] == "queued_only":
        raise Incomplete(f"{commit_path} has no recorded final observation")
    observed(commit["status"], f"{commit_path}.status")
    same(alias(commit["operation"], f"{commit_path}.operation"), operation, f"{commit_path}.operation")
    commit_ref = alias(commit["source_ref"], f"{commit_path}.source_ref")
    if commit_ref == queue_ref:
        raise Inconsistent(f"{commit_path} reuses queue-only evidence")
    at = height(commit["height"], f"{commit_path}.height")
    checkpoint = alias(commit["checkpoint"], f"{commit_path}.checkpoint")

    source = funds(row["input"], f"{path}.input")
    pay = funds(row["pay"], f"{path}.pay")
    change = funds(row["change"], f"{path}.change")
    same(change[1], source[1], f"{path}.change owner")
    if row["fees"] in UNAVAILABLE:
        raise Incomplete(f"{path}.fees unavailable")
    if not isinstance(row["fees"], list) or not row["fees"] or len(row["fees"]) > 16:
        raise Inconsistent(f"{path}.fees must enumerate 1–16 recorded fee components")
    fee = 0
    labels = set()
    for idx, raw in enumerate(row["fees"]):
        component_path = f"{path}.fees[{idx}]"
        c = record(raw, "kind atomic", component_path)
        label = alias(c["kind"], f"{component_path}.kind")
        if label in labels:
            raise Inconsistent(f"{path}.fees repeat a component")
        labels.add(label)
        fee += atoms(c["atomic"], f"{component_path}.atomic", positive=True)
    total = pay[2] + change[2] + fee
    if total > MAX_ATOMS or total != source[2]:
        raise Inconsistent(f"{path} atoms do not balance: input != pay + change + fees")
    return operation, (at, checkpoint), source, pay, change, fee, (queue_ref, commit_ref)


def read_snapshot(value, currency, domain, path, mode, expected_outputs):
    row = record(value, "source_ref status mode currency domain height checkpoint outputs", path)
    observed(row["status"], f"{path}.status")
    scope(row, currency, domain, path)
    same(alias(row["mode"], f"{path}.mode"), mode, f"{path}.mode")
    source_ref = alias(row["source_ref"], f"{path}.source_ref")
    at = height(row["height"], f"{path}.height")
    checkpoint = alias(row["checkpoint"], f"{path}.checkpoint")

    if row["outputs"] in UNAVAILABLE:
        raise Incomplete(f"{path}.outputs unavailable")
    if not isinstance(row["outputs"], list) or len(row["outputs"]) > 8:
        raise Inconsistent(f"{path}.outputs must be a bounded observation list")
    actual = {}
    for i, raw in enumerate(row["outputs"]):
        p = f"{path}.outputs[{i}]"
        item = record(raw, "output state owner atomic", p)
        output = alias(item["output"], f"{p}.output")
        if output in actual:
            raise Inconsistent(f"{path}.outputs repeat an output")
        if item["state"] in UNAVAILABLE:
            raise Incomplete(f"{p}.state unverified")
        if item["state"] == "not_present":
            if item["owner"] is not None or item["atomic"] is not None:
                raise Inconsistent(f"{p} absent output has an owner or amount")
            actual[output] = ("not_present", None, None)
        elif item["state"] in ("spendable", "spent", "not_spendable"):
            actual[output] = (
                item["state"],
                alias(item["owner"], f"{p}.owner"),
                atoms(item["atomic"], f"{p}.atomic", positive=True),
            )
        else:
            raise Inconsistent(f"{p}.state unsupported")
    if set(expected_outputs) - actual.keys():
        raise Incomplete(f"{path}.outputs lacks an explicit observation")
    if actual.keys() - set(expected_outputs):
        raise Inconsistent(f"{path}.outputs reports unrelated output labels")
    for name, expected in expected_outputs.items():
        same(actual[name], expected, f"{path}.outputs.{name}")
    return (at, checkpoint), source_ref


def evaluate(bundle):
    record(bundle, "schema scope network currency domain steps checkpoints", "document")
    same(bundle["schema"], SCHEMA, "document.schema")
    if bundle["scope"] not in ("synthetic", "sanitized_research_observations"):
        raise Inconsistent("document.scope excludes raw, private or production observations")
    same(bundle["network"], "research", "document.network")
    currency = alias(bundle["currency"], "document.currency")
    domain = alias(bundle["domain"], "document.domain")
    steps = bundle["steps"]
    if steps in UNAVAILABLE or (isinstance(steps, list) and len(steps) < 2):
        raise Incomplete("document.steps requires two recorded payments")
    if not isinstance(steps, list) or len(steps) != 2:
        raise Inconsistent("document.steps must contain exactly two payments")
    first = read_step(steps[0], currency, domain, "first")
    second = read_step(steps[1], currency, domain, "second")
    op1, at1, old, received, change1, fee1, refs1 = first
    op2, at2, follow_input, merchant, change2, fee2, refs2 = second
    if op1 == op2 or at1[0] >= at2[0] or at1[1] == at2[1]:
        raise Inconsistent("the two ordered commits must be distinct")
    same(follow_input, received, "second input versus the exact first recipient output")
    if len({old[1], received[1], merchant[1]}) != 3:
        raise Inconsistent("test must distinguish payer, recipient-turned-payer, and merchant")
    utxos = (old, received, merchant, change1, change2)
    if len({u[0] for u in utxos}) != len(utxos):
        raise Inconsistent("output labels were reused")

    views = record(
        bundle["checkpoints"], "before after_first after_second cold_reopen", "checkpoints"
    )
    def expected(states):
        return {
            item[0]: ("not_present", None, None)
            if state == "not_present" else (state, item[1], item[2])
            for item, state in zip(utxos, states)
        }

    before = expected(("spendable", "not_present", "not_present", "not_present", "not_present"))
    intermediate = expected(("spent", "spendable", "not_present", "spendable", "not_present"))
    confirmed = expected(("spent", "spent", "spendable", "spendable", "spendable"))
    prior, r0 = read_snapshot(views["before"], currency, domain, "before", "checkpoint_read", before)
    check1, r1 = read_snapshot(
        views["after_first"], currency, domain, "after_first", "checkpoint_read", intermediate
    )
    check2, r2 = read_snapshot(
        views["after_second"], currency, domain, "after_second", "checkpoint_read", confirmed
    )
    cold, r3 = read_snapshot(
        views["cold_reopen"], currency, domain, "cold_reopen", "cold_reopen_read", confirmed
    )
    if prior[0] >= at1[0] or prior[1] in {at1[1], at2[1]}:
        raise Inconsistent("baseline checkpoint does not precede both payments")
    same(check1, at1, "first payment checkpoint observation")
    same(check2, at2, "second payment checkpoint observation")
    same(cold, at2, "cold reopen checkpoint observation")
    sources = (*refs1, *refs2, r0, r1, r2, r3)
    if len(set(sources)) != len(sources):
        raise Inconsistent("queue, commit and read observations need distinct source references")
    # Each entity appears once here, after its legitimate repeats have been matched.
    identities = (
        currency, domain, op1, op2, prior[1], at1[1], at2[1],
        old[1], received[1], merchant[1], *(u[0] for u in utxos), *sources,
    )
    if len(set(identities)) != len(identities):
        raise Inconsistent("sanitized labels must not be reused across entity types")
    return {"fee_atomic_by_payment": [str(fee1), str(fee2)]}


def strict_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise Inconsistent("document contains a repeated JSON field")
        obj[key] = value
    return obj


def invalid_constant(_):
    raise Inconsistent("document contains a non-JSON numeric constant")


def parse(data):
    if len(data) > MAX_BYTES:
        raise Inconsistent("document exceeds the size limit")
    if not data.strip():
        raise Incomplete("document unavailable")
    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=strict_object, parse_constant=invalid_constant
        )
    except Inconsistent:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise Inconsistent("document is not supported UTF-8 JSON") from exc


def synthetic_example():
    """Create a canned observation transcript, never a payment or wallet request."""
    scope_fields = {"currency": "earth-research-example", "domain": "earth-lab"}
    old = ("out-funding", "payer", "5000")
    received = ("out-received", "recipient", "3000")
    merchant = ("out-merchant", "merchant", "2000")
    c1 = ("out-change-first", "payer", "1997")
    c2 = ("out-change-second", "recipient", "997")
    outputs = (old, received, merchant, c1, c2)
    status = "reported_independently_checked"

    def amount(item):
        return dict(zip(("output", "owner", "atomic"), item))

    def step(n, source, pay, change):
        op = f"observed-operation-{n}"
        return {
            **scope_fields,
            "operation": op,
            "queue": {
                "source_ref": f"queue-receipt-{n}", "operation": op, "queued": True, "settled": False
            },
            "commit": {
                "source_ref": f"commit-observation-{n}", "status": status, "operation": op,
                "height": n, "checkpoint": f"checkpoint-{n}",
            },
            "input": amount(source), "pay": amount(pay), "change": amount(change),
            "fees": [{"kind": k, "atomic": "1"} for k in ("service", "work-author", "archive")],
        }

    def snap(height_value, states, cold=False):
        observations = []
        for item, state in zip(outputs, states):
            row = amount(item)
            if state == "not_present":
                row.update(owner=None, atomic=None)
            observations.append({**row, "state": state})
        return {
            **scope_fields, "height": height_value, "checkpoint": f"checkpoint-{height_value}",
            "status": status, "outputs": observations,
            "source_ref": "cold-read" if cold else f"live-read-{height_value}",
            "mode": "cold_reopen_read" if cold else "checkpoint_read",
        }

    baseline = ("spendable", "not_present", "not_present", "not_present", "not_present")
    inter = ("spent", "spendable", "not_present", "spendable", "not_present")
    final = ("spent", "spent", "spendable", "spendable", "spendable")
    return {
        "schema": SCHEMA, "scope": "synthetic", "network": "research", **scope_fields,
        "steps": [step(1, old, received, c1), step(2, received, merchant, c2)],
        "checkpoints": {
            "before": snap(0, baseline), "after_first": snap(1, inter),
            "after_second": snap(2, final), "cold_reopen": snap(2, final, True),
        },
    }


class EvidenceTests(unittest.TestCase):
    def test_consistent_sanitized_shape_and_exact_fees(self):
        example = parse(json.dumps(synthetic_example()).encode())
        self.assertEqual(evaluate(example), {"fee_atomic_by_payment": ["3", "3"]})

    def test_same_amount_different_input_id_does_not_count(self):
        example = synthetic_example()
        example["steps"][1]["input"]["output"] = "other-output-same-amount"
        with self.assertRaisesRegex(Inconsistent, "exact first recipient output"):
            evaluate(example)

    def test_currency_and_domain_must_remain_bound(self):
        for field in ("currency", "domain"):
            with self.subTest(field=field):
                bundle = synthetic_example()
                bundle["steps"][1][field] = "other"
                with self.assertRaisesRegex(Inconsistent, field):
                    evaluate(bundle)

    def test_queue_is_not_final_even_with_a_receipt(self):
        b = synthetic_example()
        b["steps"][0]["commit"]["status"] = "queued_only"
        with self.assertRaisesRegex(Incomplete, "final observation"):
            evaluate(b)
        b = synthetic_example()
        b["steps"][0]["commit"]["source_ref"] = b["steps"][0]["queue"]["source_ref"]
        with self.assertRaisesRegex(Inconsistent, "queue-only evidence"):
            evaluate(b)

    def test_one_atom_imbalance_and_numeric_formats_fail(self):
        example = synthetic_example()
        example["steps"][1]["change"]["atomic"] = "996"
        with self.assertRaisesRegex(Inconsistent, "atoms do not balance"):
            evaluate(example)
        for invalid in (3, "-1", "01", "1.0", str(MAX_ATOMS + 1)):
            with self.subTest(atom_type=type(invalid).__name__):
                with self.assertRaises(Inconsistent):
                    atoms(invalid, "fixture")

    def test_missing_observation_is_not_absence_or_spent(self):
        b = synthetic_example()
        b["checkpoints"]["after_second"]["outputs"].pop(1)
        with self.assertRaisesRegex(Incomplete, "explicit observation"):
            evaluate(b)
        b = synthetic_example()
        b["checkpoints"]["after_second"]["outputs"][1]["state"] = "spendable"
        with self.assertRaisesRegex(Inconsistent, "out-received"):
            evaluate(b)

    def test_merchant_must_be_spendable_not_just_visible(self):
        b = synthetic_example()
        b["checkpoints"]["after_second"]["outputs"][2]["state"] = "not_spendable"
        with self.assertRaisesRegex(Inconsistent, "out-merchant"):
            evaluate(b)

    def test_cold_reopen_needs_separate_checked_observation_at_identical_head(self):
        base = synthetic_example()
        b = copy.deepcopy(base)
        b["checkpoints"]["cold_reopen"]["status"] = "unverified"
        with self.assertRaisesRegex(Incomplete, "independent observation"):
            evaluate(b)
        b = copy.deepcopy(base)
        b["checkpoints"]["cold_reopen"]["checkpoint"] = "different-head"
        with self.assertRaisesRegex(Inconsistent, "cold reopen checkpoint"):
            evaluate(b)
        b = copy.deepcopy(base)
        b["checkpoints"]["cold_reopen"]["source_ref"] = b["checkpoints"]["after_second"]["source_ref"]
        with self.assertRaisesRegex(Inconsistent, "distinct source references"):
            evaluate(b)

    def test_every_pair_of_evidence_sources_must_be_distinct(self):
        def sources(bundle):
            return [
                *(step[kind] for step in bundle["steps"] for kind in ("queue", "commit")),
                *bundle["checkpoints"].values(),
            ]

        for i, j in combinations(range(8), 2):
            with self.subTest(first=i, second=j):
                bundle = synthetic_example()
                rows = sources(bundle)
                rows[j]["source_ref"] = rows[i]["source_ref"]
                with self.assertRaisesRegex(Inconsistent, "evidence|distinct source references"):
                    evaluate(bundle)

    def test_unknown_fields_cannot_stand_in_for_evidence(self):
        for missing in (None, "unknown", "unverified"):
            for field in ("source_ref", "queued", "settled"):
                with self.subTest(missing=missing, field=field):
                    bundle = synthetic_example()
                    bundle["steps"][0]["queue"][field] = missing
                    with self.assertRaises(Incomplete):
                        evaluate(bundle)
            # A placeholder repeated consistently in every view is still missing.
            for label in ("out-received", "checkpoint-2", "cold-read", "merchant"):
                with self.subTest(missing=missing, label=label):
                    raw = json.dumps(synthetic_example()).replace(json.dumps(label), json.dumps(missing))
                    with self.assertRaises(Incomplete):
                        evaluate(parse(raw.encode()))

    def test_distinct_entities_cannot_share_an_alias_across_types(self):
        labels = ("earth-lab", "earth-research-example", "observed-operation-1",
                  "checkpoint-2", "merchant", "out-received", "cold-read")
        for old, new in combinations(labels, 2):
            with self.subTest(old=old, new=new):
                raw = json.dumps(synthetic_example()).replace(json.dumps(old), json.dumps(new))
                with self.assertRaisesRegex(Inconsistent, "entity types"):
                    evaluate(parse(raw.encode()))

    def test_duplicate_json_keys_and_live_network_are_not_accepted(self):
        with self.assertRaisesRegex(Inconsistent, "repeated JSON field"):
            parse(b'{"schema": "ok", "schema": "duplicate"}')
        b = synthetic_example()
        b["network"] = "mainnet"
        with self.assertRaisesRegex(Inconsistent, "network"):
            evaluate(b)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--self-test", action="store_true")
    modes.add_argument("--synthetic-example", action="store_true")
    ns = parser.parse_args()
    if ns.self_test:
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(EvidenceTests)
        )
        return 0 if result.wasSuccessful() else 1
    if ns.synthetic_example:
        print(json.dumps(synthetic_example(), indent=2))
        return 0
    try:
        bundle = parse(sys.stdin.buffer.read(MAX_BYTES + 1))
        details = evaluate(bundle)
        result = {
            "result": "STRUCTURE_CONSISTENT_ONLY",
            "scope": bundle["scope"],
            "protocol_verified_by_this_checker": False,
            "a01_or_mainnet_acceptance": False,
            **details,
        }
    except Incomplete as exc:
        print(json.dumps({"result": "INCOMPLETE_EVIDENCE", "reason": str(exc)}))
        return 2
    except Inconsistent as exc:
        print(json.dumps({"result": "INCONSISTENT_EVIDENCE", "reason": str(exc)}))
        return 3
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
