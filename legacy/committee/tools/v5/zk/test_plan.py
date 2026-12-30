"""Offline fixture layout checks. These tests do not accept or produce receipts."""
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

from plan import CONTEXT, Plan, generate, public_at, roster_journal, scope


IMAGE = bytes(range(32))


def h(data):
    return sha256(data).digest()


class PlanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "jobs"

    def test_tiny_exact_bytes_against_independent_reference(self):
        generate(IMAGE, self.out, "tiny")
        self.assertEqual(json.loads((self.out / "plan.json").read_bytes()), [
            {"name": "left", "children": []}, {"name": "right", "children": []},
            {"name": "pair", "children": ["left", "right"]}])
        domain = h(b"RLD-V5-TEST-CURRENCY") + h(b"RLD-V5-TEST-DOMAIN")
        prefix = b"RLD-RESEARCH-PQ-KEY-ID-V1\x01"
        identity = h(prefix + public_at(0))
        head = IMAGE + domain + struct.pack(">QQ", 1, 1)
        profile = h(b"RLD-V5-HOST-INVENTORY-1/ML-DSA-65/SHA-256/4096/65536")
        leaf_prefix = b"RLD-V5-LEAF" + profile + domain + identity + b"\x00" + struct.pack(">Q", 1)
        leaves, ids = [], []
        for i, child in enumerate(("left", "right")):
            public = public_at(128 + i)
            ids.append(h(prefix + public))
            leaves.append(h(leaf_prefix + struct.pack(">I", i) + ids[i]))
            body = head + identity + struct.pack(">BII", 0, i, 1)
            self.assertEqual((self.out / f"{child}.input").read_bytes(), b"\x01" + body + public)
            self.assertEqual((self.out / f"{child}.journal").read_bytes(),
                             b"RLD-V5-RANGE-1" + body + leaves[i] + h(ids[i]))
        body = head + identity + struct.pack(">BII", 0, 0, 2)
        self.assertEqual((self.out / "pair.input").read_bytes(),
                         b"\x02" + body + b"\x02" + leaves[0] + ids[0] + leaves[1] + ids[1])
        self.assertEqual((self.out / "pair.journal").read_bytes(),
                         b"RLD-V5-RANGE-1" + body + h(b"RLD-V5-NODE" + b"".join(leaves))
                         + h(b"".join(sorted(ids))))

    def test_verifier_requires_independent_ordered_roster(self):
        roster = [(bytes([i]) * 32, h(b"native" + bytes([i])), h(b"controller" + bytes([i])))
                  for i in range(1, 5)]
        trusted = roster_journal(IMAGE, CONTEXT, roster)
        self.assertEqual(len(trusted), 160)
        self.assertEqual(trusted[-32:], h(b"".join(b"".join(row) for row in roster)))
        for other in (roster[:2], roster[::-1], [roster[0]] * 4,
                      [(IMAGE, IMAGE, bytes(32))]):
            with self.assertRaises(ValueError):
                roster_journal(IMAGE, CONTEXT, other)
        self.assertNotEqual(trusted, roster_journal(IMAGE, replace(CONTEXT, pool_epoch=2), roster))
        self.assertNotEqual(trusted, roster_journal(IMAGE[::-1], CONTEXT, roster))

    def test_hint_is_only_an_order_and_preserves_the_public_journal(self):
        model = Plan(self.out, IMAGE)
        keys = [public_at(100 + i) for i in range(16)]
        for name, hint in [("a", False), ("b", True)]:
            model.raw(name, IMAGE, "native", 0, b"".join(keys), indexed=hint)
        self.assertEqual((self.out / "a.journal").read_bytes(), (self.out / "b.journal").read_bytes())
        data = (self.out / "b.input").read_bytes()
        self.assertEqual(data[0], 4)
        self.assertEqual(data[1:-32], (self.out / "a.input").read_bytes()[1:])
        order = struct.unpack(">16H", data[-32:])
        ids = [h(b"RLD-RESEARCH-PQ-KEY-ID-V1\x01" + k) for k in keys]
        self.assertEqual([ids[i] for i in order], sorted(ids))

    def test_bad_ranges(self):
        for start, count in [(1, 2), (-1, 1), (65536, 1), (0, 3), (0, 0), (0, 131072)]:
            with self.subTest(start=start, count=count), self.assertRaises(ValueError):
                scope(IMAGE, "native", start, count)
        self.assertEqual(len(scope(IMAGE, "controller", 65535, 1)), 41)
        for image in (b"", bytes(32), b"abc"):
            with self.assertRaises(ValueError):
                generate(image, self.out, "tiny")

    def test_bad_dependencies_or_input(self):
        plan = Plan(self.out, IMAGE)
        left = plan.raw("left", IMAGE, "native", 0, public_at(5))
        right = plan.raw("right", IMAGE, "native", 1, public_at(6))
        for children in [[right, left], [left], [left, right, left],
                         [left, replace(right, identity=h(b"other"))],
                         [left, replace(right, role="controller")],
                         [left, replace(right, run=left.run)],
                         [left, replace(right, start=2)], [left, left]]:
            with self.assertRaises(ValueError):
                plan.merge("bad", children)
        for data in (b"", public_at(9)[:-1], public_at(9) * 2):
            with self.assertRaises(ValueError):
                plan.raw("bad", IMAGE, "native", 0, data)
        self.assertFalse((self.out / "bad.input").exists())
        with self.assertRaises(FileExistsError):
            generate(IMAGE, self.out, "tiny")

    def test_incomplete_roster_never_publishes_manifest(self):
        pools = self.root / "pools"
        for i in range(4):
            folder = pools / str(i)
            folder.mkdir(parents=True)
            (folder / "identity").write_bytes(public_at(1))
        with self.assertRaisesRegex(ValueError, "duplicate identity"):
            generate(IMAGE, self.out, "full", pools, 4)
        self.assertFalse((self.out / "plan.json").exists())
        with self.assertRaises(FileNotFoundError):
            generate(IMAGE, self.root / "missing", "full", pools, 1)
        self.assertFalse((self.root / "missing/plan.json").exists())

    @unittest.skipUnless(os.getenv("RLD_V5_FIXTURE"), "set RLD_V5_FIXTURE to the public four-validator fixture")
    def test_inventory_parity(self):
        pools = Path(os.environ["RLD_V5_FIXTURE"])
        evidence = Path(__file__).resolve().parents[1] / "evidence"
        for n in (1, 4):
            target = self.out.with_name(f"jobs-{n}")
            generate(IMAGE, target, "full", pools, n)
            ref = json.loads((evidence / f"host-{n}.json").read_bytes())["runs"][0]["roster_sha256"]
            jobs = json.loads((target / "plan.json").read_bytes())
            self.assertEqual(len(jobs), 34 * n + 1)
            self.assertEqual(jobs[-1]["name"], "roster")
            self.assertEqual(len(jobs[-1]["children"]), n * 2)
            journal = (target / "roster.journal").read_bytes()
            self.assertEqual(len(journal), 160)
            self.assertEqual(journal[-32:].hex(), ref)
            if n == 1:
                hinted = self.out.with_name("indexed-roster")
                generate(IMAGE, hinted, "full-indexed", pools, n, workers=3)
                self.assertEqual((hinted / "plan.json").read_bytes(), (target / "plan.json").read_bytes())
                for job in jobs:
                    filename = job["name"] + ".journal"
                    self.assertEqual((hinted / filename).read_bytes(), (target / filename).read_bytes())
                self.assertEqual((hinted / "v0_native_00.input").read_bytes()[0], 4)


if __name__ == "__main__":
    unittest.main()
