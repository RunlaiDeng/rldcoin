"""Measurement classification must not turn a partial sample into admission."""
import unittest

from count import layout, summarize


class MeasurementTests(unittest.TestCase):
    def setUp(self):
        self.rows = []
        for pool in ("native", "controller"):
            for shard in range(16):
                self.rows.append(dict(name=f"v0_{pool}_{shard:02}", image="fixture",
                                      segments=2, user_cycles=4, padded_cycles=8,
                                      proof_verified=False, status="EXECUTED_ONLY"))
            self.rows.append(dict(name=f"v0_{pool}", image="fixture",
                                  proof_verified=False, status="HOST_ONLY"))
        self.rows.append(dict(self.rows[-1], name="roster", journal_sha256="expected"))

    def test_counts_only_executed_shards(self):
        row = summarize(self.rows)
        self.assertEqual(row["executed_shards"], 32)
        self.assertEqual(row["totals"], dict(segments=64, user_cycles=128, padded_cycles=256))
        self.assertFalse(row["proof_verified"])
        self.assertFalse(row["admission_verified"])

    def test_four_validator_split_counts_aggregates_separately(self):
        rows = [dict(self.rows[0 if raw else -1], name=name) for name, raw in layout(4, 1024)]
        summary = summarize(rows, 4, 1024)
        self.assertEqual(len(rows), 649)
        self.assertEqual(summary["executed_shards"], 512)
        self.assertEqual(summary["host_only_parents"], 137)
        self.assertFalse(summary["admission_verified"])
        for args in [(4, 4096), (1, 1024), (7, 1024), (4, 999), (2, 1024)]:
            with self.assertRaises(ValueError):
                summarize(rows, *args)
        with self.assertRaises(ValueError):
            summarize([dict(rows[0], user_cycles=9)] + rows[1:], 4, 1024)

    def test_rejects_missing_mixed_or_mislabelled_rows(self):
        rows = self.rows
        for altered in [rows[:-1], rows[::-1], rows[1:], [rows[0]] + rows,
                        rows[:-1] + [dict(rows[-1], status="EXECUTED_ONLY")]]:
            with self.assertRaises(ValueError):
                summarize(altered)
        for change in [dict(image="other"), dict(proof_verified=True), dict(segments=False),
                       dict(status="HOST_ONLY"), dict(user_cycles=0), dict(padded_cycles=-1)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                summarize([dict(rows[0], **change)] + rows[1:])


if __name__ == "__main__":
    unittest.main()
