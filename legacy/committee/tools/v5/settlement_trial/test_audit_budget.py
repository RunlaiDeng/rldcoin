"""Offline arithmetic, schema and byte-comparison tests. No signed trial is simulated."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_budget as check
import budget
from test_budget import observations


class BudgetAudit(unittest.TestCase):
    def test_independent_totals_and_minimum_sample_size(self):
        for n in (1, 2, 3, 4):
            rows = observations(n)
            stats = check.recompute(rows, n)
            self.assertEqual(stats, budget.summarize(rows, n))
            self.assertEqual(stats["paired_replay_cost_evaluated"], n >= 3)
            self.assertEqual(stats["core_replay_cpu_reduction_percent"], 60.0 if n >= 3 else None)
            self.assertIs(stats["compressed_proof_target_evaluated"], False)
            self.assertIsNone(stats["full_proof_cost_reduction_percent"])
            for arm, cpu in (("reference", 100), ("candidate", 40)):
                totals = stats["totals"][arm]
                self.assertEqual(totals["core"], dict(cpu_ns=cpu*n, wall_ns=150*n, peak_rss_kib=89+n))
                self.assertEqual(totals["including_interop"],
                                 dict(cpu_ns=(cpu+60)*n, wall_ns=220*n, peak_rss_kib=99+n))

    def test_replay_savings_do_not_measure_succinct_proofs(self):
        rows = observations(3)
        for row in rows:
            if row["arm"] == "candidate":
                row["generation"]["cpu_ns"] = 1
                row["reference_interop"]["cpu_ns"] = 10000
        stats = check.recompute(rows, 3)
        self.assertEqual(stats["core_replay_cpu_reduction_percent"], 89.0)
        self.assertFalse(stats["compressed_proof_target_evaluated"])
        self.assertIsNone(stats["full_proof_cost_reduction_percent"])
        for field, value in (("compressed_proof_target_evaluated", True),
                             ("full_proof_cost_reduction_percent", 89.0),
                             ("paired_replay_cost_evaluated", 1),
                             ("core_replay_cpu_reduction_percent", 88.99999)):
            with self.assertRaises(ValueError):
                check.expect({**stats, field: value}, stats)

    def test_negative_savings_and_mutated_raw_data(self):
        rows = observations(3)
        rows[1]["generation"]["cpu_ns"] = 500
        stats = check.recompute(rows, 3)
        self.assertEqual(stats["core_replay_cpu_reduction_percent"], -96.66667)
        for phase in check.PHASES:
            for metric in check.METRICS:
                changed = deepcopy(rows)
                changed[-1][phase][metric] += 200
                with self.assertRaises(ValueError):
                    check.expect(stats, check.recompute(changed, 3))

    def test_order_count_extra_fields_and_types(self):
        rows = observations(3)
        for wrong in (rows[:-1], rows[:2]*3, rows[::-1], rows[:2]+rows[2:4][::-1]+rows[4:]):
            with self.assertRaises(ValueError):
                check.recompute(wrong, 3)
        for n in (True, 1.0, 0, -1):
            with self.assertRaises(ValueError):
                check.recompute(rows[:2], n)
        for change in ({"pair": True}, {"pair": 1.0}, {"arm": "candidate"}, {"extra": 0},
                       {"generation": {}}, {"cold_verification": None}):
            with self.assertRaises(ValueError):
                check.recompute([{**rows[0], **change}, *rows[1:]], 3)
        for metric in (*check.METRICS, "unknown"):
            for bad in (True, -1, 0, 2**63, 0.1, "42", None):
                wrong = deepcopy(rows)
                wrong[0]["reference_interop"][metric] = bad
                with self.assertRaises(ValueError):
                    check.recompute(wrong, 3)

    def test_summary_is_recomputed_before_optional_materials(self):
        rows = observations(2)
        # Deliberately absent settlement and build data. Inconsistent accounting
        # and scope changes must be rejected even before any fixture can be read.
        partial = dict(**check.PROFILE, **budget.summarize(rows, 2), runs=rows, pairs=2,
                       machine="test", kernel="test", public_s1_nonce="0",
                       settlement=None, executable_sha256=None, public_files_and_stdout=None)
        for field, value in (("paired_replay_cost_evaluated", True),
                             ("core_replay_cpu_reduction_percent", 60.0), ("scope", "proof"),
                             ("notice", "full proof"),
                             ("nonce_search", 0), ("os_page_cache_cleared", True),
                             ("new_process_each_phase", False), ("test_witness_repeated", False)):
            with self.assertRaisesRegex(ValueError, field):
                check.audit({**partial, field: value})
        for n in ("00", -2, str(2**64), None, "0 ", "1:2"):
            with self.assertRaisesRegex(ValueError, "nonce"):
                check.audit({**partial, "public_s1_nonce": n})
        with self.assertRaisesRegex(ValueError, "nonce"):
            check.audit(partial, nonce="1")
        with self.assertRaisesRegex(ValueError, "totals"):
            partial["totals"]["candidate"]["including_interop"]["wall_ns"] += 1
            check.audit(partial)

    def test_strict_json(self):
        for data in (b'{"runs":1,"runs":2}', b'{"k":{"a":1,"a":2}}', b'{"k":NaN}',
                     b'{"k":-Infinity}', b'[]', b'{}{}'):
            with self.assertRaises(ValueError):
                check.parse(data)
        raw = b'{"ledger_authority":false,"value":0}\n'
        self.assertEqual(check.compact(check.parse(raw)), raw)
        self.assertEqual(check.parse(json.dumps(check.PROFILE).encode()), check.PROFILE)

    def test_public_bytes_and_executable_comparisons_never_execute_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = [root / arm for arm in check.ARMS]
            builds = {}
            for p in paths:
                p.mkdir()
                builds[p.name] = {}
                for name in ("settlement_trial", "verify_pair"):
                    raw = (p.name+name).encode()
                    (p / name).write_bytes(raw)
                    builds[p.name][name] = sha256(raw).hexdigest()
            check.check_builds(builds, *paths)
            with self.assertRaises(ValueError):
                check.check_builds(builds, paths[0], None)
            with self.assertRaises(ValueError):
                check.check_builds(builds, *paths[::-1])
            path = paths[0] / "verify_pair"
            raw = path.read_bytes()
            entry = dict(bytes=len(raw), sha256=sha256(raw).hexdigest())
            check.check_bytes(entry, raw, "test")
            with self.assertRaises(ValueError):
                check.check_bytes(entry, raw[::-1], "test")
            with self.assertRaises(ValueError):
                check.check_bytes({**entry, "bytes": len(raw)+1}, raw, "test")
            path.write_bytes(raw[::-1])
            with self.assertRaises(ValueError):
                check.check_builds(builds, *paths)
            with self.assertRaises(ValueError):
                check.read(path, len(raw)-1)
            alias = root / "alias"
            alias.symlink_to(path)
            with self.assertRaises(ValueError):
                check.read(alias, len(raw))


if __name__ == "__main__":
    unittest.main()
