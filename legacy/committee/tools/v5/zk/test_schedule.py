"""Local fake CLI for scheduling tests only. No proving backend or receipt."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from schedule import tree


RUNNER = r'''
from pathlib import Path
import json, os, subprocess, sys, time

command, folder, *args = sys.argv[1:]
plan = Path(folder)
mode = (plan / "mode").read_text()
assert os.environ["RAYON_NUM_THREADS"] == "2"
assert os.environ["RLD_V5_R0VM"] == sys.executable
assert "RISC0_PROVER" not in os.environ
assert len(args) == {"host": 0, "job": 2, "verify": 1}[command]
if args:
    assert Path(args[0]) == plan.parent / "receipts"
name = args[-1] if command == "job" else command
with (plan / "events").open("a") as stream:
    print(name, file=stream)
if command != "job":
    sys.exit(4 if mode == command else 0)
if name == "pair":
    assert all((plan / child).exists() for child in ("left", "right"))
elif mode == "siblings":
    (plan / (name + ".ready")).touch()
    while not all((plan / (child + ".ready")).exists() for child in ("left", "right")):
        time.sleep(0.01)
if mode == "cancel" and name == "right":
    while not (plan / "started").exists():
        time.sleep(0.01)
    sys.exit(6)
if name == "left":
    if mode == "failure":
        sys.exit(5)
    if mode in ("timeout", "cancel"):
        # An engine descendant inherits this open file and holds the lock.
        lock = (plan / "engine").open("w")
        import fcntl
        fcntl.flock(lock, fcntl.LOCK_EX)
        (plan / "started").touch()
        subprocess.run([sys.executable, "-c", "import time; time.sleep(20)"], pass_fds=[lock.fileno()])
    if mode == "extra":
        print("{}")
(plan / name).touch()
print(json.dumps(dict(name="wrong" if mode == "mismatch" else name,
                      proof_verified=(mode != "unverified"),
                      status="VERIFIED" if name == "right" else "PROVED")))
'''


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.plan = base / "plan"
        self.plan.mkdir(mode=0o700)
        self.receipts = base / "receipts"
        runner = base / "runner"
        runner.write_text(f"#!{sys.executable}\n" + RUNNER)
        runner.chmod(0o700)
        self.command = [sys.executable, "-B", Path(__file__).with_name("schedule.py"),
                        "--runner", runner, "--engine", sys.executable, "--plan", self.plan,
                        "--receipts", self.receipts, "--threads", "2"]
        self.manifest([("left", []), ("right", []), ("pair", ["left", "right"])])

    def manifest(self, jobs):
        (self.plan / "plan.json").write_text(json.dumps(
            [dict(name=n, children=c) for n, c in jobs]))

    def launch(self, mode, workers=1, timeout=5):
        (self.plan / "mode").write_text(mode)
        (self.plan / "events").write_text("")
        result = subprocess.run([*self.command, "--workers", str(workers), "--timeout", str(timeout)],
                                env=dict(os.environ, RISC0_PROVER="unexpected"),
                                text=True, capture_output=True, timeout=10)
        self.events = (self.plan / "events").read_text().splitlines()
        return result

    def test_parallel_siblings_then_parent_then_verify(self):
        result = self.launch("siblings", workers=2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.events[0], "host")
        self.assertCountEqual(self.events[1:3], ["left", "right"])
        self.assertEqual(self.events[3:], ["pair", "verify"])
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([row["name"] for row in rows][-1], "pair")
        self.assertEqual(sorted(row["status"] for row in rows), ["PROVED", "PROVED", "VERIFIED"])

    def test_fail_closed(self):
        for mode in ("host", "failure", "extra", "unverified", "mismatch", "verify"):
            with self.subTest(mode=mode):
                result = self.launch(mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr)
                if mode == "verify":
                    self.assertEqual(self.events[-1], "verify")
                else:
                    self.assertEqual(self.events, ["host"] if mode == "host" else ["host", "left"])
                    self.assertEqual(result.stdout, "")

    def test_timeout_includes_engine(self):
        result = self.launch("timeout", timeout=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("left: timed out", result.stderr)
        self.assertEqual(self.events, ["host", "left"])
        with (self.plan / "engine").open() as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_failure_cancels_active_sibling(self):
        result = self.launch("cancel", workers=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("right: runner exited 6", result.stderr)
        self.assertCountEqual(self.events, ["host", "left", "right"])
        with (self.plan / "engine").open() as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_limits_and_private_storage(self):
        for workers in (0, 9):
            self.assertNotEqual(self.launch("test", workers).returncode, 0)
            self.assertFalse(self.events)
        self.receipts.mkdir()
        self.receipts.chmod(0o755)
        self.assertNotEqual(self.launch("test").returncode, 0)
        self.assertFalse(self.events)

    def test_invalid_trees(self):
        for jobs in ([], [("a", []), ("a", [])], [("a", []), ("b", [])],
                     [("a", ["b"]), ("b", [])], [("a", []), ("b", ["a", "a"])],
                     [("../a", [])], [(str(i), []) for i in range(8193)]):
            self.manifest(jobs)
            with self.assertRaises(ValueError):
                tree(self.plan)


if __name__ == "__main__":
    unittest.main()
