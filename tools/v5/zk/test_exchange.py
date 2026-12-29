"""Worker handoff tests. The subprocess checks plumbing only, never a real proof."""
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from exchange import collect, pack
from plan import generate

ERRORS = (ValueError, OSError, subprocess.SubprocessError)
RUNNER = r'''
from hashlib import sha256
from pathlib import Path
import json, stat, sys

base = Path(__file__).parent
command, journal, receipt = sys.argv[1:]
journal, receipt = Path(journal), Path(receipt)
assert command == "verify-root" and journal == base / "plan" / "pair.journal"
assert not receipt.samefile(base / "candidate")
assert stat.S_IMODE(receipt.parent.stat().st_mode) == 0o700
data = receipt.read_bytes()
row = dict(status="RANGE_VERIFIED", ledger_authority=False, receipt_bytes=len(data),
           image=bytes(range(32)).hex(), journal_sha256=sha256(journal.read_bytes()).hexdigest())
if data == b"replace":
    (base / "candidate").write_bytes(b"changed after verification")
elif data == b"fail":
    sys.exit(1)
elif data == b"extra":
    print("{}")
else:
    row.update(json.loads(data))
print(json.dumps(row))
'''


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.plan = self.base / "plan"
        generate(bytes(range(32)), self.plan, "tiny")
        self.receipts = self.base / "receipts"
        self.receipts.mkdir(mode=0o700)
        for child in ("left", "right"):
            (self.receipts / f"{child}.receipt").write_bytes(child.encode())
        self.runner = self.base / "runner"
        self.runner.write_text(f"#!{sys.executable}\n" + RUNNER)
        self.runner.chmod(0o700)
        self.candidate = self.base / "candidate"
        self.target = self.receipts / "pair.receipt"

    def test_pack_minimal_parent_and_leaf(self):
        for name, children in [("pair", ["left", "right"]), ("left", [])]:
            out = self.base / name
            pack(self.plan, self.receipts, name, out)
            for folder in [out, out / "plan", out / "receipts"]:
                self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
            self.assertEqual(set(out.iterdir()), {out / "plan", out / "receipts"})
            files = ["plan.json", f"{name}.input", f"{name}.journal"]
            files.extend(f"{child}.journal" for child in children)
            for source, names in [(self.plan, files),
                                  (self.receipts, [f"{c}.receipt" for c in children])]:
                dest = out / source.name
                self.assertCountEqual([p.name for p in dest.iterdir()], names)
                for filename in names:
                    self.assertEqual((dest / filename).read_bytes(), (source / filename).read_bytes())
            with self.assertRaises(ERRORS):
                pack(self.plan, self.receipts, name, out)

    def test_pack_rejects_missing_and_linked_sources(self):
        for name in ["../left", "absent"]:
            with self.assertRaises(ERRORS):
                pack(self.plan, self.receipts, name, self.base / "bad")
        child = self.receipts / "left.receipt"
        child.unlink()
        with self.assertRaises(ERRORS):
            pack(self.plan, self.receipts, "pair", self.base / "missing")
        child.symlink_to(self.receipts / "right.receipt")
        with self.assertRaises(ERRORS):
            pack(self.plan, self.receipts, "pair", self.base / "linked")

    def receive(self):
        collect(self.runner, self.plan, self.receipts, "pair", self.candidate)

    def test_collect_publishes_verified_snapshot_once(self):
        self.candidate.write_bytes(b"replace")
        self.receive()
        self.assertEqual(self.candidate.read_bytes(), b"changed after verification")
        self.assertEqual(self.target.read_bytes(), b"replace")
        self.candidate.write_bytes(b"{}")
        with self.assertRaises(ERRORS):
            self.receive()
        self.assertEqual(self.target.read_bytes(), b"replace")

    def test_collect_rejects_linked_candidate(self):
        source = self.base / "source"
        source.write_bytes(b"{}")
        self.candidate.symlink_to(source)
        with self.assertRaises(ERRORS):
            self.receive()
        self.assertFalse(self.target.exists())

    def test_collect_rejects_failure_or_mismatched_verifier_output(self):
        cases = [b"fail", b"extra", dict(status="HOST_ONLY"), dict(ledger_authority=True),
                 dict(receipt_bytes=0), dict(image="00" * 32), dict(journal_sha256="ff" * 32)]
        for case in cases:
            with self.subTest(case=case):
                self.candidate.write_bytes(case if isinstance(case, bytes) else json.dumps(case).encode())
                with self.assertRaises(ERRORS):
                    self.receive()
                self.assertFalse(self.target.exists())


if __name__ == "__main__":
    unittest.main()
