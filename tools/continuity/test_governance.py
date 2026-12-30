"""End-to-end offline exercise. Synthetic committees, clocks and replay data only."""
from copy import deepcopy
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

import continuity
import governance as g
import native
from test_native import sample

HERE = Path(__file__).resolve().parent
START = 1_800_000_000


def synthetic_commit(draft, before):
    currency = bytes.fromhex(before["currency"])
    header = ["RLD-NATIVE-RELATION-1", currency, bytes.fromhex(before["domain"]),
              before["height"] + 1, bytes.fromhex(before["checkpoint"]),
              bytes.fromhex(before["state_root"]), bytes([42]) * 32, bytes([15]) * 32,
              bytes.fromhex(before["configuration"]), bytes([16]) * 32]
    tip = native._cbor([header, b"", [], []])
    checkpoint = hashlib.sha256(native._cbor(["RLD-CHECKPOINT", native.PROTOCOL,
                                             currency, *header])).hexdigest()
    after = dict(before, checkpoint=checkpoint, epoch=draft["next"]["epoch"],
                 configuration=native.configuration_id(draft["next"]),
                 height=header[3], remaining_keys=65536, state_root=header[6].hex())
    return tip, after


class Governance(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.path = Path(self.scratch.name)
        self.draft, self.before, fees, ids = sample()
        self.checkpoint = self.before["checkpoint"]
        self.tip, self.after = synthetic_commit(self.draft, self.before)
        self.keys = {}

        def group(prefix):
            group = {}
            for i in range(4):
                name = f"{prefix}-{i}"
                key = MLDSA65PrivateKey.generate()
                self.keys[name] = key
                group[name] = key.public_key().public_bytes_raw().hex()
            return group

        self.current = {k: self.before[k] for k in ("currency", "domain", "genesis",
                                                    "epoch", "checkpoint")}
        self.current.update(format="rld-councils-v1", generation=0, mandate=g.digest("charter"),
                            councils={r: group(r) for r in g.BOARDS})
        self.head = g.digest(self.current)
        evidence = {}
        for name in g.EVIDENCE:
            (self.path / name).write_bytes(name.encode())
            evidence[name] = hashlib.sha256(name.encode()).hexdigest()
        plan = g.load(HERE / "example.json")
        self.proposal = dict(format="rld-continuity-v1", parent=self.head, published_at=START,
                             target_epoch=2,
                             configuration=self.before["configuration"], evidence=evidence,
                             validators=ids, successors={r: group("next-" + r) for r in g.BOARDS},
                             fee_policy=fees, shares_bps=plan["policy"]["shares_bps"],
                             budget=plan["scenario"])
        self.notice = dict(proposal=g.digest(self.proposal), first_seen=START)
        self.votes = {}
        for side, groups in zip(g.SIDES, [self.current["councils"], self.proposal["successors"]]):
            self.votes[side] = {role: {
                name: self.keys[name].sign(g.message(self.proposal, side, role)).hex()
                for name in list(group)[:3]} for role, group in groups.items()}

    def review(self, now=START + g.NOTICE):
        return g.preflight(self.current, self.head, self.proposal, self.path, self.notice,
                           self.votes, self.draft, self.before, self.checkpoint, now)

    def test_cli_succession_and_retirement(self):
        def invoke(*args, now=START + g.NOTICE):
            with patch.object(continuity.time, "time", return_value=now):
                return continuity.run(continuity.parser().parse_args(list(map(str, args))))

        for name in ("current", "proposal", "draft", "before", "after", "votes"):
            continuity.save(self.path / name, getattr(self, name))
        (self.path / "tip").write_bytes(self.tip)
        common = ["--current", self.path / "current", "--head", self.head, "--proposal",
                  self.path / "proposal", "--evidence", self.path]
        observation = invoke("observe", *common, "--out", self.path / "notice", now=START)
        self.assertEqual(observation["notice"], self.notice)
        self.assertEqual(sum(observation["forecast"]["lost_quarter_closing"].values()), 0)
        common.extend(["--notice", self.path / "notice", "--notice-id", observation["notice_id"],
                       "--before", self.path / "before", "--votes", self.path / "votes",
                       "--draft", self.path / "draft", "--checkpoint", self.before["checkpoint"]])
        review = invoke("check", *common, "--out", self.path / "receipt")
        self.assertFalse(review["committed"])
        common.extend(["--receipt", self.path / "receipt", "--receipt-id", review["receipt_id"],
                       "--after", self.path / "after", "--tip", self.path / "tip",
                       "--confirmed-checkpoint", self.after["checkpoint"], "--out", self.path / "new"])
        confirmed = invoke("confirm", *common)
        successor = g.load(self.path / "new")
        self.assertEqual(confirmed["next_head"], g.digest(successor))
        self.assertEqual(successor["generation"], 1)
        self.assertEqual(successor["councils"], self.proposal["successors"])
        with self.assertRaises(ValueError):
            g.validate_transition(successor, confirmed["next_head"], self.proposal)
        with self.assertRaises(FileExistsError):
            invoke("confirm", *common)
        (self.path / "receipt").write_text("{}")
        with self.assertRaisesRegex(ValueError, "untrusted"):
            invoke("confirm", *common)

    def test_three_out_of_four_in_all_four_groups(self):
        for side in g.SIDES:
            for role in g.BOARDS:
                votes = deepcopy(self.votes)
                votes[side][role].popitem()
                with self.assertRaises(ValueError):
                    g.approvals(self.current, self.proposal, votes)
        v = self.votes["incoming"]["operators"]
        v[next(iter(v))] = next(iter(self.votes["outgoing"]["operators"].values()))
        with self.assertRaisesRegex(ValueError, "signature"):
            self.review()

    def test_notice_and_expiry(self):
        for age in (-1, g.NOTICE - 1, g.LIFETIME):
            with self.assertRaisesRegex(ValueError, "review period"):
                self.review(START + age)
        self.review(START + g.LIFETIME - 1)
        self.proposal["validators"][-1] = "ff" * 32
        with self.assertRaisesRegex(ValueError, "publication"):
            self.review()
        self.notice["proposal"] = g.digest(self.proposal)
        with self.assertRaisesRegex(ValueError, "signature"):
            self.review()

    def test_no_restart_of_approval_clock(self):
        self.notice["first_seen"] += g.LIFETIME - g.NOTICE
        with self.assertRaisesRegex(ValueError, "public notice"):
            self.review(START + g.LIFETIME)
        self.notice["first_seen"] = START - 1
        with self.assertRaisesRegex(ValueError, "public notice"):
            self.review()

    def test_independence_and_immutable_scope(self):
        for change in ({"mint": 1}, {"emergency": True}, {"format": "unknown"},
                       {"parent": "ff" * 32}, {"target_epoch": 1},
                       {"successors": self.current["councils"]},
                       {"validators": self.proposal["validators"][:1]}):
            with self.assertRaises(ValueError):
                g.validate_transition(self.current, self.head, dict(self.proposal, **change))
        roles = self.proposal["successors"]
        roles["reviewers"]["next-reviewers-0"] = roles["operators"]["next-operators-1"]
        with self.assertRaisesRegex(ValueError, "shared governance key"):
            self.review()

    def test_evidence_and_head(self):
        with self.assertRaisesRegex(ValueError, "head"):
            g.inspect(self.current, g.digest("other"), self.proposal, self.path)
        (self.path / "funds").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "evidence"):
            self.review()

    def test_separate_funding_and_service_mandate(self):
        for key, value in (("minimum_service", "0"), ("minimum_archive", 1),
                           ("minimum_work_author", str(10**21)), ("new_issuance", 1),
                           ("service_owner", self.proposal["fee_policy"]["archive_owner"])):
            p = deepcopy(self.proposal)
            p["fee_policy"][key] = value
            with self.assertRaises(ValueError):
                g.review_budget(p)
        self.proposal["fee_policy"]["service_owner"]["threshold"] = 1
        with self.assertRaises(ValueError):
            g.review_budget(self.proposal)

    def test_runway_and_full_year_stress(self):
        p = deepcopy(self.proposal)
        p["budget"]["opening"]["validators"] -= 1
        with self.assertRaisesRegex(ValueError, "runway"):
            g.review_budget(p)
        phase = self.proposal["budget"]["phases"][0]
        phase["transactions"] = 99
        with self.assertRaisesRegex(ValueError, "consume opening"):
            g.review_budget(self.proposal)
        self.proposal["budget"]["phases"] = [dict(phase, periods=3, transactions=103),
                                              dict(phase, periods=9)]
        with self.assertRaisesRegex(ValueError, "lost quarter"):
            g.review_budget(self.proposal)

    def test_pinned_replay_before(self):
        for k in ("genesis", "checkpoint", "source_digest", "domain", "currency", "configuration"):
            original = self.before[k]
            self.before[k] = g.digest("different")
            with self.assertRaises(ValueError):
                self.review()
            self.before[k] = original
        self.before["issued_atomic"] = "1"
        with self.assertRaisesRegex(ValueError, "exceeds issued"):
            self.review()

    def test_confirmation_requires_matching_link_and_balances(self):
        receipt = self.review()
        for change in (dict(configuration=self.before["configuration"]), dict(epoch=1),
                       dict(height=1002), dict(state_root=g.digest("other")),
                       dict(outputs=2), dict(issued_atomic="1"), dict(retired_atomic="1"),
                       dict(mint_records=2), dict(remaining_keys=5), dict(checkpoint=g.digest("fork"))):
            after = dict(self.after, **change)
            with self.assertRaises(ValueError):
                g.successor(self.current, self.proposal, receipt, after, after["checkpoint"],
                            self.before, self.tip)
        for tip in (b"", self.tip[:100], self.tip[:101] + b"x" + self.tip[102:]):
            with self.assertRaises(ValueError):
                g.successor(self.current, self.proposal, receipt, self.after,
                            self.after["checkpoint"], self.before, tip)

    def test_strict_json(self):
        for invalid in ('{"a":1,"a":2}', '{"n":1.0}', '{"n":NaN}'):
            (self.path / "invalid").write_text(invalid)
            with self.assertRaises(ValueError):
                g.load(self.path / "invalid")

    def test_zero_volume_and_long_run(self):
        plan = g.load(HERE / "example.json")
        for transactions, expected in [(100, None), (50, 7), (0, 4)]:
            plan["scenario"]["phases"][0]["transactions"] = transactions
            r = simulate_plan(plan)
            self.assertEqual(r["first_shortfall_period"], expected)
            self.assertTrue(r["conserved"])
        plan["scenario"]["available_supply"] = 100 * native.ATOMS
        plan["scenario"]["phases"][0].update(periods=12000, transactions=100)
        report = simulate_plan(plan)
        self.assertEqual(report["archive_locked"], 12 * native.ATOMS)
        self.assertEqual(report["opening"], report["closing"])
        self.assertIsNone(report["first_shortfall_period"])


def simulate_plan(plan):
    return g.simulate(plan["policy"], plan["scenario"])


if __name__ == "__main__":
    unittest.main()
