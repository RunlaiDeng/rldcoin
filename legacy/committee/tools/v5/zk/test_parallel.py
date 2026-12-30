"""Local cooperation, controlled recovery and alternate partition boundaries."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from auth import key_id
from fixture import public_at
from plan import LEAF_KEYS, Plan, generate
from recover import recover
from schedule import claim, tree

# Only exercise coordinator behavior here. Real verification runs via recheck.py
# or recover.py with a separately built, trusted V5 verifier.
RUNNER = r"""
from pathlib import Path
import hashlib, json, os, sys, time
mode, path, *args = sys.argv[1:]
if mode == "verify-root":
    journal = Path(path).read_bytes()
    receipt = Path(args[0]).read_bytes()
    if receipt != journal:
        sys.exit(2)
    print(json.dumps(dict(status="RANGE_VERIFIED", ledger_authority=False,
          image=journal[14:46].hex(), receipt_bytes=len(receipt),
          journal_sha256=hashlib.sha256(journal).hexdigest())))
    sys.exit(0)
plan = Path(path)
if mode == "host":
    sys.exit(0)
out = Path(args[0])
if mode == "verify":
    assert all((out / (name + ".receipt")).read_bytes() == (plan / (name + ".journal")).read_bytes()
               for name in ("left", "right", "pair"))
    sys.exit(1 if (plan / "refuse-final").exists() else 0)
assert mode == "job"
name = args[-1]
target = out / (name + ".receipt")
if not target.exists():
    if name == "pair":
        assert all((out / (child + ".receipt")).is_file() for child in ("left", "right"))
    else:
        (out / (name + ".started")).touch()
        while not all((out / (child + ".started")).exists() for child in ("left", "right")):
            time.sleep(0.01)
    with target.open("xb") as f:
        f.write((plan / (name + ".journal")).read_bytes())
    status = "PROVED"
else:
    assert target.read_bytes() == (plan / (name + ".journal")).read_bytes()
    status = "VERIFIED"
print(json.dumps(dict(name=name, status=status, proof_verified=True)))
"""


class Cooperation(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.plan = self.base / "plan"
        self.out = self.base / "results"
        self.runner = self.base / "runner"
        self.runner.write_text(f"#!{sys.executable}\n" + RUNNER)
        self.runner.chmod(0o700)
        generate(bytes(range(32)), self.plan, "tiny")

    def test_two_one_slot_coordinators_share_exactly_three_jobs(self):
        cmd = [sys.executable, "-I", "-B", Path(__file__).with_name("schedule.py"),
               "--runner", self.runner, "--plan", self.plan, "--receipts", self.out,
               "--engine", sys.executable, "--workers", "1", "--timeout", "15"]
        processes = [subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                     for _ in range(2)]
        fresh = []
        try:
            for child in processes:
                stdout, stderr = child.communicate(timeout=35)
                self.assertEqual(child.returncode, 0, stderr)
                rows = [json.loads(s) for s in stdout.splitlines()]
                self.assertCountEqual([r["name"] for r in rows], ["left", "right", "pair"])
                fresh.extend(r["name"] for r in rows if r["status"] == "PROVED")
            self.assertCountEqual(fresh, ["left", "right", "pair"])
        finally:
            for child in processes:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    def test_crashed_process_releases_its_slot_and_stale_file_is_harmless(self):
        fd = claim(self.base, "left")
        with os.fdopen(fd, "wb") as lock:
            self.assertIsNone(claim(self.base, "left"))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with os.fdopen(claim(self.base, "left"), "wb"):
            pass
        (self.base / "alias.lock").symlink_to(self.base / "left.lock")
        with self.assertRaises(OSError):
            claim(self.base, "alias")

    def test_verify_each_worker_result_recover_and_fail_closed(self):
        a = self.base / "a"
        b = self.base / "b"
        a.mkdir()
        b.mkdir()
        for name in ["left", "right", "pair"]:
            folder = b if name == "right" else a
            (folder / f"{name}.receipt").write_bytes((self.plan / f"{name}.journal").read_bytes())
        (a / "right.receipt").write_bytes(b"wrong")
        res = recover(self.runner, self.plan, [a], self.out, 2, 30)
        self.assertEqual(res["status"], "PARTIAL")
        self.assertIsNone(res["root_kind"])
        self.assertEqual(res["missing"], ["right"])
        self.assertFalse((self.out / "right.receipt").exists())
        res = recover(self.runner, self.plan, [self.out, a, b], self.base / "second", 2, 30)
        self.assertEqual(res["status"], "PLAN_VERIFIED")
        self.assertEqual(res["verified_jobs"], 3)
        self.assertEqual(res["rejected_source_indices"], {"right": [1]})
        self.assertEqual(res["root_kind"], "RANGE_VERIFIED")
        self.assertFalse(res["ledger_authority"])
        self.assertEqual((a / "right.receipt").read_bytes(), b"wrong")
        with self.assertRaises(FileExistsError):
            recover(self.runner, self.plan, [a, b], self.out, 1, 20)
        (self.plan / "refuse-final").touch()
        with self.assertRaises(subprocess.CalledProcessError):
            recover(self.runner, self.plan, [a, b], self.base / "last", 1, 20)


class SplitChecks(unittest.TestCase):
    def test_each_partition_preserves_the_full_range_and_detects_cross_leaf_duplicates(self):
        # Use a real 4096-key public fixture. Every partition must yield the
        # same complete-range journal including its sorted key-list digest.
        image = bytes(range(32))
        identity = key_id(public_at(0))
        data = b"".join(public_at(i + 128) for i in range(4096))
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            ref = Plan(folder / "reference", image)
            expected = ref.raw("ref", identity, "controller", 4096, data).journal(ref.head)
            for leaf_keys in LEAF_KEYS:
                out = folder / str(leaf_keys)
                p = Plan(out, image)
                result = p.shard("test", identity, "controller", 4096, data,
                                 indexed=True, leaf_keys=leaf_keys)
                self.assertEqual(result.journal(p.head), expected)
                (out / "plan.json").write_text(json.dumps(p.jobs))
                remaining, _ = tree(out)
                self.assertEqual(remaining["test"], 0 if leaf_keys == 4096 else 4096 // leaf_keys)
            p = Plan(folder / "bad", image)
            with self.assertRaises(ValueError):
                p.shard("bad", identity, "controller", 0, data[:-1952] + data[:1952],
                        indexed=True, leaf_keys=1024)
            self.assertFalse((folder / "bad" / "bad.journal").exists())
            for size in (128, 255, 1000, 8192, True, 0):
                with self.assertRaises(ValueError):
                    p.shard("bad", identity, "controller", 0, data, indexed=True, leaf_keys=size)


if __name__ == "__main__":
    unittest.main()
