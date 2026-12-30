"""Unit checks for disposable path files and an optional full-inventory check."""
from dataclasses import replace
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from auth import PUBLIC_BYTES, key_id
from bench import CONTEXT
from committee import Committee, Member, opening
from fixture import public_at
from inventory import (KEYS, POOLS, RAW, SHARD, SHARDS, Inventory, digest, fold,
                       inspect, leaf)
from paths import Index, TREE_BYTES, build


class PathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name)
        cls.folder = cls.base / "keys"
        cls.folder.mkdir()
        cls.dest = cls.base / "index"
        cls.identity = key_id(public_at(0))
        (cls.folder / "identity").write_bytes(public_at(0))
        # Sparse, position-only test trees. Unused entries are zero padding.
        # This is NOT a valid inventory. The integration test runs real admission.
        cls.reference = {}
        row = [cls.identity]
        empty = key_id(bytes(PUBLIC_BYTES))
        for role, pool in enumerate(POOLS):
            for i in range(SHARDS):
                with (cls.folder / f"{pool}-{i:02}").open("xb") as f:
                    f.truncate(RAW)
            prefix = CONTEXT.prefix(cls.identity, pool)
            keys = {pos: public_at(128 + role * KEYS + pos)
                    for pos in (0, SHARD - 1, SHARD, KEYS - 1)}
            ids = [empty] * KEYS
            for pos, public in keys.items():
                ids[pos] = key_id(public)
                shard, offset = divmod(pos, SHARD)
                with (cls.folder / f"{pool}-{shard:02}").open("r+b") as f:
                    f.seek(offset * PUBLIC_BYTES)
                    f.write(public)
            level = [leaf(prefix, i, kid) for i, kid in enumerate(ids)]
            for pos, public in keys.items():
                root, path = fold(level, pos)
                cls.reference[pool, pos] = Member(cls.identity, public, path)
            row.append(root)
        cls.committee = Committee(CONTEXT, Inventory(digest(b"unit"), (tuple(row),), 0), 1)
        build(cls.committee, [cls.folder], cls.dest)
        cls.index = Index(cls.committee, [cls.folder], cls.dest)

    def test_exact_paths_across_boundaries(self):
        self.assertEqual(sum(p.stat().st_size for p in (self.dest / "trees").iterdir()),
                         2 * TREE_BYTES)
        for args, expected in self.reference.items():
            self.assertEqual(self.index.openings(*args), (expected,))
        for args in (("native", True), ("native", -1), ("controller", KEYS), ("other", 1)):
            with self.assertRaises(ValueError):
                self.index.openings(*args)

    def test_reads_check_siblings_and_raw_key_each_time(self):
        tree = self.dest / "trees" / f"{self.identity.hex()}-native"
        for file, offset in [(tree, 32), (tree, (KEYS - 1) * 32), (self.folder / "native-00", 0)]:
            with file.open("r+b", buffering=0) as f:
                f.seek(offset)
                original = f.read(1)
                try:
                    f.seek(offset)
                    f.write(bytes([original[0] ^ 1]))
                    with self.assertRaises(ValueError):
                        self.index.openings("native", 0)
                finally:
                    f.seek(offset)
                    f.write(original)
        self.assertEqual(self.index.openings("native", 0), (self.reference["native", 0],))

    def test_context_roster_and_incomplete_build(self):
        other = replace(self.committee, context=replace(CONTEXT, epoch=CONTEXT.epoch + 1))
        with self.assertRaises(ValueError):
            Index(other, [self.folder], self.dest).openings("native", 0)
        changed = self.base / "changed"
        with self.assertRaises(ValueError):
            build(other, [self.folder], changed)
        self.assertFalse(changed.exists())
        with self.assertRaises(FileExistsError):
            build(self.committee, [self.folder], self.dest)
        for workers in (True, 0, 9):
            with self.assertRaises(ValueError):
                build(self.committee, [self.folder], changed, workers=workers)
        wrong = self.base / "wrong"
        wrong.mkdir()
        (wrong / "identity").write_bytes(public_at(1))
        with self.assertRaises(ValueError):
            Index(self.committee, [wrong], self.dest)

    @unittest.skipUnless(os.getenv("RLD_V5_FIXTURE"), "set RLD_V5_FIXTURE for full comparison")
    def test_admitted_four_validator_paths(self):
        folders = [Path(os.environ["RLD_V5_FIXTURE"]) / str(i) for i in range(4)]
        committee = Committee(CONTEXT, inspect(CONTEXT, folders, self.base, workers=4), 1)
        target = self.base / "full"
        build(committee, folders, target, workers=4)
        index = Index(committee, folders[::-1], target)
        for pool, pos in [("native", SHARD), ("controller", KEYS - 1)]:
            expected = sorted((opening(d, CONTEXT, pool, pos) for d in folders),
                              key=lambda m: m.identity)
            self.assertEqual(index.openings(pool, pos), tuple(expected))


if __name__ == "__main__":
    unittest.main()
