"""Offline observation tests. No external endpoints are contacted."""
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import soak

ROOT = Path(__file__).resolve().parents[1]
# String parsing fixtures only. No dial is permitted in these tests.
PEERS = ["1.1.1.1:9736", "8.8.8.8:9736", "9.9.9.9:9736"]
BLOCK = dict(network=soak.NETWORK, height=42, tip="a" * 64, state_root="b" * 64,
             total_work="2688", issued=str(42 * 10**24))
CFG = dict(network=soak.NETWORK, peers=PEERS,
           monitor_sha256=hashlib.sha256(Path(soak.__file__).read_bytes()).hexdigest(),
           binary_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())


def tick(streak, t, work=4096, boot="foo", offset=0, tip=None, count=3):
    agreed = {"total_work": str(work), "tip": tip or f"{work:064x}"}
    rows = [agreed] * count + [None] * (3 - count)
    return streak.observe(boot, 1_800_000_000_000 + t + offset, 1000 + t, agreed, rows)


class ObservationTests(unittest.TestCase):
    def test_full_elapsed_period_requires_progress_and_real_time(self):
        # Simulate observation arithmetic only. Never emit these as uptime evidence.
        s = soak.Streak()
        for t in range(0, soak.DURATION_MS, 60_000):
            s = tick(s, t, work=t + 1)
        self.assertFalse(s.complete)
        self.assertTrue(tick(s, soak.DURATION_MS, work=soak.DURATION_MS + 1).complete)
        self.assertFalse(tick(s, soak.DURATION_MS, work=soak.DURATION_MS + 1, offset=-1).complete)
        self.assertFalse(tick(tick(soak.Streak(), 0), soak.DURATION_MS).complete)

    def test_missing_third_node_is_not_a_three_node_trial(self):
        s = soak.Streak()
        for t in range(0, soak.DURATION_MS + 1, 60_000):
            s = tick(s, t, work=t + 1, count=2)
        self.assertEqual(s.elapsed, soak.DURATION_MS)
        self.assertFalse(s.complete)
        reset = tick(s, soak.DURATION_MS + 60_000, boot="restart")
        self.assertFalse(reset.complete)

    def test_verify_rejects_short_interval_changed_tools_and_malformed_samples(self):
        with tempfile.TemporaryDirectory() as path:
            dest = Path(path) / "obs.db"
            command = [sys.executable, "-IB", soak.__file__, "--db", str(dest)]

            def run(*args):
                return subprocess.run([*command, *args], text=True, capture_output=True)

            db = sqlite3.connect(dest)
            try:
                soak.prepare(db, CFG)
                soak.record(db, ("boot", 1, 1), [BLOCK, BLOCK, None])
                first = json.loads(run("report").stdout)
                self.assertEqual(first["last_sample"]["streak_matching_endpoints"], 2)
                self.assertIn("30-day", run("verify", "--binary", __file__).stderr)
                self.assertIn("fingerprints", run("verify", "--binary", soak.__file__).stderr)
                soak.record(db, ("boot", 60_001, 60_001), [BLOCK] * 3)
                second = json.loads(run("report").stdout)
                self.assertNotEqual(first["retained_metrics"]["observations_sha256"],
                                    second["retained_metrics"]["observations_sha256"])
                self.assertEqual(second, json.loads(run("report").stdout))
                soak.record(db, ("boot", 120_001, 120_001), [dict(BLOCK, extra=0)] * 3)
                self.assertNotEqual(run("report").returncode, 0)
            finally:
                db.close()

    def test_no_credit_across_interruptions(self):
        s = tick(tick(soak.Streak(), 0), 60_000)
        self.assertEqual(s.elapsed, 60_000)
        for expected, run in [
                ("gap", tick(s, 180_001)),
                ("gap", tick(s, 30_000)),
                ("reboot", tick(s, 120_000, boot="different")),
                ("clock_step", tick(s, 120_000, offset=6000)),
                ("inconsistent_tip", tick(s, 120_000, work=5000, tip=s.last["tip"])),
                ("work_regression", tick(s, 120_000, work=42)),
                ("no_majority", s.observe("foo", 120_000, 120_000, None, [None] * 3))]:
            self.assertEqual((run.reason, run.elapsed), (expected, 0))
        for t in range(120_000, 660_001, 60_000):
            s = tick(s, t)
        self.assertEqual((s.reason, s.elapsed), ("stalled", 0))

    def test_majority_includes_unavailable_endpoints(self):
        self.assertEqual(soak.common([BLOCK, BLOCK, None]), BLOCK)
        self.assertIsNone(soak.common([BLOCK, BLOCK, None, None]))
        self.assertIsNone(soak.common([BLOCK, dict(BLOCK, state_root="c" * 64), None]))
        for patch_row in [dict(height=0), dict(height=True), dict(issued="1"),
                          dict(height=1, issued=str(2 * soak.ATOMS), total_work="64"),
                          dict(height=1, issued=str(soak.ATOMS), total_work="63"), dict(issued=str(soak.CAP + 1)),
                          dict(network="c" * 64), dict(total_work="0"), dict(tip=soak.NETWORK)]:
            with patch.object(soak, "call", return_value=dict(BLOCK, **patch_row)):
                self.assertIsNone(soak.probe(Path("unused"), "unused"))

    def test_replay_on_reopen_and_retention(self):
        with tempfile.TemporaryDirectory() as path, patch.object(soak, "RETAIN", 3):
            dest = Path(path) / "obs.db"
            db = sqlite3.connect(dest)
            soak.prepare(db, CFG)
            for stamp in range(0, 240_000, 60_000):
                soak.record(db, ("boot", stamp, stamp), [BLOCK, BLOCK, None])
            db.close()
            db = sqlite3.connect(dest)
            try:
                soak.prepare(db, CFG)
                metrics = {}
                result, summary, seen = soak.replay(db, 3, metrics)
                self.assertEqual((result.elapsed, seen), (120_000, 3))
                self.assertEqual(metrics["peers"][0]["agreed"], 3)
                self.assertEqual(metrics["peers"][2]["valid"], 0)
                self.assertEqual(metrics["max_gap_ms"], 60_000)
                self.assertFalse(summary["completed_30_days"])
                with self.assertRaises(ValueError):
                    soak.prepare(db, dict(CFG, binary_sha256="x"))
                db.execute("DELETE FROM samples WHERE seq=3")
                with self.assertRaises(ValueError):
                    soak.replay(db, 3)
            finally:
                db.close()

    def test_observer_profile_rejects_other_networks(self):
        profile = dict(domain="open-testnet-1", network=soak.NETWORK, development=False, testnet=True,
                       monetary=False, issuance_cap_atoms=str(soak.CAP))
        with patch.object(soak, "call", return_value=profile):
            self.assertEqual(soak.profile(Path(__file__), PEERS)["peers"], PEERS)
            for field, value in dict(domain="open-research", network="1" * 64,
                                     monetary=True, development=True, testnet=False, issuance_cap_atoms="1").items():
                with self.subTest(field), self.assertRaises(ValueError):
                    with patch.object(soak, "call", return_value={**profile, field: value}):
                        soak.profile(Path(__file__), PEERS)

    def test_standalone_service_templates(self):
        def render(*args):
            return subprocess.run([sys.executable, "-IB", str(ROOT / "deploy/install_testnet.py"),
                                   "--show-unit", *args], capture_output=True, text=True)
        self.assertIn("--testnet node", render("node", "--bootstrap").stdout)
        self.assertIn("DynamicUser=yes", render("node", "--seed", PEERS[0]).stdout)
        self.assertNotEqual(render("node", "--bootstrap", "--mine-to", "not an address").returncode, 0)
        self.assertNotEqual(render("node", "--bootstrap", "--prune-keep", "1").returncode, 0)
        self.assertIn("--prune-keep 8640", render("node", "--bootstrap", "--prune-keep", "8640").stdout)
        args = [s for ip in PEERS for s in ("--peer", ip)]
        self.assertIn("soak.py --db", render("monitor", *args).stdout)
        self.assertNotEqual(render("monitor", *args[:-2]).returncode, 0)
        for bad in ["127.0.0.1:9736", "10.0.0.1:9736", "1.1.1.1:9737", "8.8.4.4:123",
                    "224.0.0.1:9736", "8.8.4.4:1234\nExecStart=bogus"]:
            with self.assertRaises(ValueError):
                soak.endpoints([*PEERS[:2], bad])


if __name__ == "__main__":
    unittest.main()
