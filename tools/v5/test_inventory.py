import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from auth import PUBLIC_BYTES, Purpose, Scope, key_id, sign
from committee import Committee, Member
from fixture import public_at
from inventory import (Context, Inventory, digest, evaluate, fold, inspect, leaf, node, process_shard,
                       SHARD, SHARDS, KEYS, RAW, stored_run, unique, verify_member)


CTX = Context(digest(b"currency"), digest(b"home"), 2, 3)


class InventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identity = key_id(public_at(0))
        cls.prefix = CTX.prefix(cls.identity, "native")
        # Format-only host import samples. Signing tests use generated keys.
        cls.data = b"".join(i.to_bytes(4, "big") + bytes(PUBLIC_BYTES-4) for i in range(SHARD))

    def test_shape_and_domain_separation(self):
        self.assertEqual(KEYS, 65536)
        self.assertEqual(RAW, 7995392)
        self.assertEqual(SHARDS, 16)
        self.assertEqual(len({self.prefix, CTX.prefix(self.identity, "controller"),
            replace(CTX, epoch=3).prefix(self.identity, "native"),
            replace(CTX, currency=digest(b"other")).prefix(self.identity, "native"),
            replace(CTX, domain=digest(b"other")).prefix(self.identity, "native"),
            CTX.prefix(key_id(public_at(2)), "native")}), 6)
        self.assertNotEqual(CTX.prefix(self.identity, "controller"),
                            replace(CTX, pool_epoch=2).prefix(self.identity, "controller"))
        for invalid in [True, -1, 65536]:
            with self.assertRaises(ValueError):
                leaf(self.prefix, invalid, bytes(32))

    def test_last_position_real_path_and_rejections(self):
        root, _, path = evaluate(self.data, self.prefix, 15, 4095)
        full, upper = fold([digest(b"other")] * 15 + [root], 15)
        public = self.data[-PUBLIC_BYTES:]
        args = [CTX, self.identity, "native", full, 65535, public, path + upper]
        verify_member(*args)
        for i, value in enumerate([replace(CTX, epoch=3), key_id(public_at(9)), "controller",
                                   root, 65534, public_at(8), path]):
            modified = args.copy()
            modified[i] = value
            with self.assertRaises(ValueError):
                verify_member(*modified)

    def test_independent_shard_input(self):
        for data, shard in [(self.data[:-1], 0), (self.data + b"x", 0), (self.data, 16),
                            (self.data, -1), (self.data[:PUBLIC_BYTES] * SHARD, 0)]:
            with self.assertRaises(ValueError):
                evaluate(data, self.prefix, shard)

    def test_cache_cannot_change_the_trusted_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "raw"
            path.write_bytes(self.data)
            args = path, self.prefix, 0, Path(tmp)
            cold = process_shard((*args, False))
            hit = process_shard((*args, True))
            self.assertEqual(cold[:3], hit[:3])
            self.assertFalse(cold[3])
            self.assertTrue(hit[3])
            entry, = [p for p in Path(tmp).iterdir() if p != path]
            with entry.open("r+b") as f:
                f.write(bytes(32))
            self.assertNotEqual(process_shard((*args, True))[2], cold[2])
            self.assertEqual(process_shard((*args, False)), cold)
            self.assertFalse(process_shard(((path, self.prefix, 1, Path(tmp), True)))[3])

    def test_global_merge_duplicate_identity_pool_shard_or_validator(self):
        a, b, c, d = [bytes([i]) * 32 for i in range(4)]
        self.assertEqual(list(unique([[b, d], [a], [c]], 4)), [a, b, c, d])
        for groups in [[[a], [a, b]], [[a, d], [b, d]], [[b, a]], [[a], [b], [c], [a]]]:
            with self.assertRaisesRegex(ValueError, "shared or unsorted"):
                list(unique(groups, sum(map(len, groups))))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            list(unique([[a]], 2))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "short"
            path.write_bytes(a)
            with self.assertRaisesRegex(ValueError, "short"):
                list(stored_run(path, digest(a)))

    def test_reject_bad_count_missing_inputs_and_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "identity").write_bytes(public_at(0))
            for count, kw in [(2, {}), (0, {}), (130, {}), (4, {}), (1, {"workers": 9}),
                              (1, {"max_temp_bytes": 1}), (1, {"expected": bytes(32)})]:
                with self.assertRaises(ValueError):
                    inspect(CTX, [base] * count, base, **kw)
            with self.assertRaises(FileNotFoundError):
                inspect(CTX, [base], base)


class CommitteeTests(unittest.TestCase):
    def test_threshold_under_original_controller_and_reject_new_epoch(self):
        # Small unit trees exercise the verifier. A full inventory is tested by bench.py.
        keys = [MLDSA65PrivateKey.generate() for _ in range(4)]
        roster, members = [], []
        for identity, private in zip(sorted(key_id(public_at(i)) for i in range(4)), keys):
            public = private.public_key().public_bytes_raw()
            path = tuple(digest(bytes([i])) for i in range(16))
            root = leaf(CTX.prefix(identity, "controller"), 0, key_id(public))
            for sibling in path:
                root = node(root, sibling)
            roster.append((identity, digest(b"unused"), root))
            members.append(Member(identity, public, path))
        old = Committee(CTX, Inventory(digest(b"old"), tuple(roster), 0), 10)
        next_epoch = Committee(replace(CTX, epoch=3, pool_epoch=4),
                               replace(old.inventory, commitment=digest(b"new")), 65546)
        scope = Scope(old.profile(), CTX.currency, digest(b"genesis"), CTX.domain, 2, 0, 0,
                      digest(b"creation"), digest(b"export"), digest(b"controller"), 0)
        purpose = Purpose.CONTROLLER_COMMIT
        policy = old.policy(purpose, scope, members)
        votes = sorted(sign(key, policy, scope) for key in keys[:3])
        self.assertEqual(old.verify_votes(purpose, scope, members, votes), 3)
        for cfg, target, people, batch in [
                (next_epoch, scope, members, votes), (old, scope, members[::-1], votes),
                (old, replace(scope, operation=digest(b"cancel")), members, votes),
                (old, replace(scope, pool_index=1), members, votes),
                (old, scope, members, votes[:2]), (old, scope, members[:3], votes)]:
            with self.assertRaises(ValueError):
                cfg.verify_votes(purpose, target, people, batch)


if __name__ == "__main__":
    unittest.main()
