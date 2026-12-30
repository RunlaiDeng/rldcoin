"""Fast checks for the real fixture and unmodified staged circuits, without proving."""
from hashlib import sha256
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_batch as check
from stage import install, settlement


class BatchedPaths(unittest.TestCase):
    def setUp(self):
        data = (check.EVIDENCE / "paths.bin").read_bytes()
        self.assertEqual(sha256(data).hexdigest(), check.PIN)
        self.rows = [data[i:i+712] for i in range(0, len(data), 712)]

    def test_shared_suffixes_and_ordered_pairs(self):
        stats = check.plan(self.rows)
        self.assertEqual(stats["unique_nodes"], 56)
        self.assertEqual(stats["unique_joins"], [30, 17, 11, 8])
        chains = [check.chain(path, pos) for pos, path in enumerate(self.rows)]
        # Adjacent leaves share a parent hash but their first steps prove
        # different indices, inputs, and sibling values.
        self.assertNotEqual(chains[0][0], chains[1][0])
        self.assertEqual(chains[0][1:], chains[1][1:])
        self.assertNotEqual(chains[0][-1], chains[5][-1])
        self.assertNotEqual(chains[0][-1], chains[6][-1])

    def test_order_and_mutated_siblings_fail(self):
        for invalid in (self.rows[:-1], self.rows[::-1], self.rows + self.rows[:1]):
            with self.assertRaises(ValueError):
                check.plan(invalid)
        for level in range(16):
            bad = bytearray(self.rows[1])
            bad[200 + level*32] ^= 1
            with self.assertRaisesRegex(ValueError, "wrong root"):
                check.chain(bytes(bad), 1)

    def test_staging_keeps_circuits_and_verifiers_intact(self):
        with tempfile.TemporaryDirectory() as folder:
            original, batched = Path(folder)/"original", Path(folder)/"batched"
            settlement.install(original)
            install(batched)
            for file in original.rglob("*"):
                if file.is_file():
                    name = file.relative_to(original)
                    expected = file.read_bytes()
                    if name.as_posix() == "src/membership.rs":
                        expected += b"\npub mod batched;\n"
                    self.assertEqual((batched/name).read_bytes(), expected, str(name))
            self.assertTrue((batched/"src/membership/batched.rs").is_file())
            self.assertTrue((batched/"src/bin/rld-batched-paths.rs").is_file())


if __name__ == "__main__":
    unittest.main()
