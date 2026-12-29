#!/usr/bin/env python3
"""Toy issuance/UX fixture. No mining, signatures, RPC, blockchain, or rewards."""
import argparse
import json
import random
import subprocess
import sys
import unittest
from dataclasses import dataclass, field
from pathlib import Path

ROOTS = 4096
SLOTS_PER_ROOT = 1_000_000
ATOMS = 10**24
REWARD = ATOMS
CAP = ROOTS * SLOTS_PER_ROOT * REWARD
MAX_ROUNDS = 10_000
SEED = 20261222

@dataclass
class IssuanceFixture:
    """One contiguous synthetic root. No placement or real certificate checks."""
    slots: int
    cursor: int = 0
    credits: dict[str, int] = field(default_factory=dict)
    receipts: dict[int, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 1 <= self.slots <= MAX_ROUNDS:
            raise ValueError("fixture slot bound")

    def observe(self, slot: int, miner: str, status: str) -> str:
        if status == "queued":
            return "awaiting_certification"
        if status != "synthetic_certified":
            return "not_issued"
        if slot in self.receipts:
            return "duplicate" if self.receipts[slot] == miner else "conflicting_slot"
        if slot != self.cursor or slot >= self.slots:
            return "out_of_order_or_exhausted"
        self.receipts[slot] = miner
        self.credits[miner] = self.credits.get(miner, 0) + REWARD
        self.cursor += 1
        return "synthetic_ledger_credit"

def run(rates: tuple[int, ...], rounds: int, stale_per_mille: int, seed: int) -> dict:
    if not rates or not all(type(r) is int and r >= 0 for r in rates):
        raise ValueError("fictional weights must be nonnegative integers")
    if type(stale_per_mille) is not int or not 0 <= stale_per_mille <= 1000:
        raise ValueError("stale fixture bound")
    ledger = IssuanceFixture(rounds)
    rng = random.Random(seed)
    # A separate stream gives both rate scenarios the same stale schedule.
    stale_rng = random.Random(seed ^ 0x5A17)
    stale = 0
    no_work = 0
    total = sum(rates)
    for _ in range(rounds):
        if total == 0:
            no_work += 1
            continue
        draw = rng.randrange(total)
        for i, w in enumerate(rates):
            if draw < w:
                miner = f"fixture_{i + 1}"
                break
            draw -= w
        if ledger.observe(ledger.cursor, miner, "queued") != "awaiting_certification":
            raise RuntimeError("fixture queue observation did not await certification")
        if stale_rng.randrange(1000) < stale_per_mille:
            stale += 1
            continue
        if ledger.observe(ledger.cursor, miner, "synthetic_certified") != "synthetic_ledger_credit":
            raise RuntimeError("fixture certification did not credit the ledger")
    issued = sum(ledger.credits.values())
    if not (issued == ledger.cursor * REWARD == len(ledger.receipts) * REWARD <= CAP):
        raise RuntimeError("fixture issuance accounting does not reconcile")
    return {
        "weights": rates, "fictional_rounds": rounds, "stale_cases": stale,
        "no_work_cases": no_work, "synthetic_issued_slots": ledger.cursor,
        "synthetic_issued_atoms": str(issued),
        "synthetic_winner_slots": {
            name: atoms // REWARD for name, atoms in sorted(ledger.credits.items())
        },
        "synthetic_top_share_ppm": (
            max(ledger.credits.values()) * 1_000_000 // issued if issued else None
        ),
    }

class FixtureTests(unittest.TestCase):
    def test_exact_units(self):
        self.assertEqual(ROOTS * SLOTS_PER_ROOT * REWARD, CAP)
        self.assertEqual(REWARD, 10**24)
        self.assertEqual(CAP, 4_096_000_000 * ATOMS)

    def test_queued_replay_conflict_and_exhaustion(self):
        state = IssuanceFixture(1)
        self.assertEqual(state.observe(0, "alice", "queued"), "awaiting_certification")
        self.assertEqual(state.credits, {})
        self.assertEqual(state.observe(1, "alice", "synthetic_certified"), "out_of_order_or_exhausted")
        self.assertEqual(state.observe(0, "alice", "synthetic_certified"), "synthetic_ledger_credit")
        self.assertEqual(state.observe(0, "alice", "synthetic_certified"), "duplicate")
        self.assertEqual(state.observe(0, "bob", "synthetic_certified"), "conflicting_slot")
        self.assertEqual(state.observe(1, "bob", "synthetic_certified"), "out_of_order_or_exhausted")
        self.assertEqual(state.credits, {"alice": REWARD})

    def test_no_work_and_all_stale_do_not_issue(self):
        self.assertEqual(run((0, 0), 10, 0, SEED)["synthetic_issued_slots"], 0)
        self.assertEqual(run((1,), 10, 1000, SEED)["synthetic_issued_slots"], 0)

    def test_reference_scenarios_reproduce_and_concentration_changes(self):
        equal = run((1, 1, 1, 1), 1_000, 100, SEED)
        concentrated = run((9, 1, 1, 1), 1_000, 100, SEED)
        self.assertEqual(equal, run((1, 1, 1, 1), 1_000, 100, SEED))
        self.assertEqual(equal["synthetic_issued_slots"] + equal["stale_cases"], 1000)
        self.assertEqual(equal["stale_cases"], concentrated["stale_cases"])
        self.assertGreater(concentrated["synthetic_top_share_ppm"], equal["synthetic_top_share_ppm"])

    def test_cli_report_is_identical_with_python_optimization(self):
        script = str(Path(__file__).resolve())
        command = [sys.executable, "-E", "-B"]
        expected = subprocess.check_output([*command, script])
        for optimization in ("-O", "-OO"):
            with self.subTest(optimization=optimization):
                self.assertEqual(
                    subprocess.check_output([*command, optimization, script]),
                    expected,
                )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    if parser.parse_args().self_test:
        unittest.main(argv=["issuance_fixture"])
        return
    print(json.dumps({
        "scope": "OFFLINE_TOY_ONLY_NO_REAL_MINING_OR_ISSUANCE",
        "seed": SEED, "consensus_verified": False, "profit_forecast": False,
        "theoretical_cap_atoms": str(CAP), "per_slot_reward_atoms": str(REWARD),
        "scenarios": {
            "equal": run((1, 1, 1, 1), 1_000, 100, SEED),
            "concentrated": run((9, 1, 1, 1), 1_000, 100, SEED),
            "completely_stale": run((9, 1, 1, 1), 1_000, 1000, SEED),
        }
    }, indent=2))

if __name__ == "__main__":
    main()
