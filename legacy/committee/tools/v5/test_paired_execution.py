import unittest
from paired_execution import comparison, vm


class ExecutionChecks(unittest.TestCase):
    def setUp(self):
        a = dict(status="ADMISSION_EXECUTED_ONLY", source_digest="s", image="i",
                 witness_sha256="w", journal_sha256="j", validators=1, inventory_keys=131072,
                 currency="c", domain="d", segment_limit_po2=18, proof_generated=False,
                 admission_verified=False, user_cycles=400, padded_cycles=500, segments=5)
        self.rows = {"baseline": a, "candidate": dict(a, user_cycles=70, padded_cycles=100, segments=1)}

    def test_no_proof_metric(self):
        self.assertEqual(comparison(self.rows), dict(user_cycles=82.5, padded_cycles=80, segments=80))

    def test_same_work(self):
        for name in ("witness_sha256", "journal_sha256", "currency", "domain", "image",
                     "source_digest", "inventory_keys", "segment_limit_po2", "validators"):
            with self.subTest(name=name), self.assertRaises(vm.Failure):
                comparison(dict(self.rows, candidate=dict(self.rows["candidate"], **{name: "other"})))

    def test_reject_small_or_verified_samples(self):
        for diff in ({"inventory_keys": 4096}, {"proof_generated": True},
                     {"admission_verified": True}, {"status": "FAILED"}):
            with self.subTest(diff=diff), self.assertRaises(vm.Failure):
                comparison({key:dict(row, **diff) for key, row in self.rows.items()})
