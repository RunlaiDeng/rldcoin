"""Synthetic timing accounting only. No prover, network or cryptographic fixtures."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import time_report as tr


def manifest(folder):
    records = [f"{sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
               for p in sorted(folder.iterdir()) if p.name != "SHA256SUMS"]
    (folder / "SHA256SUMS").write_text("".join(records), encoding="ascii")


class TimeReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        for i in range(8):
            (self.folder / f"time-{i}").write_bytes(f"1.10 3.11 0.09 {100+i}\n".encode())
        self.batch = self.folder / "batch-time"
        self.batch.write_bytes(b"3.30 12.45 0.35 120\n")
        self.counts = self.folder / "batch.json"
        self.counts.write_text(json.dumps(dict(
            paths=8, logical_nodes=128, unique_nodes=56, logical_joins=[64, 32, 16, 8],
            unique_joins=[30, 17, 11, 8], leaves=8, finishes=8, circuit_builds=7,
            local_verifications=264, ledger_authority=False)))
        manifest(self.folder)

    def test_serial_sums_original_peak_and_signed_changes(self):
        out = tr.report(self.folder)
        self.assertEqual(out["original"], dict(wall_seconds=8.8, user_seconds=24.88,
                         system_seconds=0.72, cpu_seconds=25.6, peak_rss_kib=107))
        self.assertEqual(out["batched"]["cpu_seconds"], 12.8)
        self.assertEqual(out["membership_cpu_reduction_percent"], 50)
        self.assertEqual(out["membership_wall_reduction_percent"], 62.5)
        self.assertEqual(out["membership_peak_rss_reduction_percent"], -12.14953)
        self.assertEqual([row["position"] for row in out["original_paths"]], list(range(8)))
        for key in ("timing_provenance_authenticated", "proofs_verified_here", "kit_compared"):
            self.assertFalse(out[key])

    def test_over_eighty_percent_still_excludes_full_proof_target(self):
        self.batch.write_bytes(b"0.50 1.28 0.00 50\n")
        manifest(self.folder)
        out = tr.report(self.folder)
        self.assertEqual(out["membership_cpu_reduction_percent"], 95)
        self.assertEqual(out["paired_runs"], 1)
        self.assertFalse(out["full_proof_cost_evaluated"])
        self.assertIsNone(out["full_proof_cost_reduction_percent"])

    def test_invalid_time_lines(self):
        for line in (b"", b"0.00 0.01 0.01 1\n", b"1.00 0.00 0.00 1\n", b"1.00 1.00 1.00 0\n",
                     b"1.00 2.00 0.0 100\n", b"1.00 1.00 NaN 100\n", b"0.50 0.50 0.00 1\r\n",
                     b"1.00 -2.01 0.03 1\n", b"1.00 2.00 1.00 1\n"*2, b"1.00 2.00 1.00 1",
                     b"1.00 1.00 0.01 9999999999999999999\n",
                     b"Command exited with non-zero status 1\n1.00 0.10 0.00 3\n"):
            with self.subTest(line=line), self.assertRaises(ValueError):
                tr.parse_time(line)
        self.batch.write_bytes(b"2880.00 1.00 0.01 30\n")
        manifest(self.folder)
        with self.assertRaisesRegex(ValueError, "timeout"):
            tr.report(self.folder)

    def test_count_schema_and_json_types(self):
        good = self.counts.read_bytes()
        for obj in ({"paths": 8.0}, {"ledger_authority": 0}, {"local_verifications": 138},
                    {"unique_joins": [30, 17, 11, 7]}, {"unexpected": True}, {"unique_nodes": 57}):
            with self.assertRaises(ValueError):
                tr.counts(json.dumps({**json.loads(good), **obj}).encode())
        with self.assertRaisesRegex(ValueError, "duplicate"):
            tr.counts(b'{"paths":8,' + good[1:])

    def test_manifest_must_cover_exact_artifact_without_duplicates(self):
        file = self.folder / "SHA256SUMS"
        good = file.read_bytes()
        lines = good.splitlines(keepends=True)
        for bad in (good+lines[0], b"".join(lines[1:]), good.replace(b"time-0", b"../x"),
                    good[:-1], good.replace(b"  time-1", b" time-1")):
            file.write_bytes(bad)
            with self.assertRaises(ValueError):
                tr.report(self.folder)
        file.write_bytes(good)
        self.batch.write_bytes(b"3.31 12.45 0.35 120\n")
        with self.assertRaisesRegex(ValueError, "checksum"):
            tr.report(self.folder)

    def test_missing_file_extra_file_symlink_and_wrong_kit(self):
        with self.assertRaises(ValueError):
            tr.report(self.folder, self.folder)
        extra = self.folder / "time-8"
        extra.write_bytes(self.batch.read_bytes())
        with self.assertRaises(ValueError):
            tr.report(self.folder)
        extra.unlink()
        self.batch.unlink()
        with self.assertRaises(ValueError):
            tr.report(self.folder)
        self.batch.symlink_to(self.folder / "time-0")
        manifest(self.folder)
        with self.assertRaisesRegex(ValueError, "regular file"):
            tr.report(self.folder)


if __name__ == "__main__":
    unittest.main()
