"""Join two isolated four-node devnet partitions over loopback TLS.

The eight nodes share a funded ancestor. The lower-work partition confirms a
payment. After the two groups reconnect, the payment must return to the pool
and be confirmed exactly once on the new branch. No remote peers, real funds,
production PoW costs or simulated wall-clock uptime are involved.
"""
import argparse
import json
import os
from pathlib import Path
import tempfile

from network_trial import ATOMS, Trial, check


class StabilityTrial(Trial):
    def __init__(self, binary, root, signer=None):
        super().__init__(binary, root, False, signer=signer)
        # Ensure every test block can use a slot, independent of the wall clock.
        self.cmd.extend(["--start", "1"])

    def converge(self, group, target, pending):
        def matches(label):
            state = self.status(label)
            return (state["pending"] == pending and
                    all(state[k] == target[k] for k in
                        ("network", "tip", "height", "issued", "state_root", "total_work")))

        self.wait(f"{group} convergence at {target['height']}",
                  lambda: all(matches(name) for name in group), timeout=90)

    def partition(self, group, target):
        self.start(group[0])
        for name in group[1:]:
            self.start(name, "--seed", self.contacts[group[0]])
        self.converge(group, target, 0)

    def exercise(self):
        left, right = "abcd", "efgh"
        sender, recipient, miner = [
            self.run("wallet", "--wallet", path, "--password-stdin",
                     password=True)["address"]
            for path in ("payer.wallet", "payee.wallet", "miner.wallet")
        ]
        # Reproduce height 1 in a separate directory by full block verification.
        base = self.run("mine", "--data", "a", "--to", sender)
        self.run("export", "--data", "a", "--out", "common.jsonl")
        self.run("import", "--data", "e", "--input", "common.jsonl",
                 "--expected-tip", base["tip"])
        self.start("a")
        amount, fee = ATOMS // 4, 17
        self.run("sign", "--wallet", "payer.wallet", "--password-stdin",
                 "--to", recipient, "--amount", str(amount), "--fee", str(fee),
                 "--nonce", "1", "--out", "payment.json", password=True)
        self.run("submit", "--peer", self.contacts["a"], "--input", "payment.json")
        check(self.status("a")["pending"] == 1, "missing submitted payment")
        self.stop("a")

        losing = self.run("mine", "--data", "a", "--to", miner, "--blocks", "80")
        winning = self.run("mine", "--data", "e", "--to", miner, "--blocks", "96")
        check(int(winning["total_work"]) > int(losing["total_work"]), "incorrect branch work")
        self.partition(left, losing)
        self.partition(right, winning)
        check(self.status("d", recipient)["balance"] == str(amount), "left payment missing")
        check(self.status("e", recipient)["balance"] == "0", "unexpected right payment")

        # A regular pruned node must follow a heavier chain whose fork point
        # predates the oldest retained body. Its archive peers can relay the
        # detached payment even when this node no longer has its signed bytes.
        self.stop("c")
        compact = self.run("prune", "--data", "c", "--keep", "32")
        check(compact["pruned_through"] == losing["height"] - 32, "pruning boundary")
        self.start("c", "--seed", self.contacts["a"])
        self.converge(left, losing, 0)

        # Restore a single connection between the two groups.
        self.stop("d")
        self.start("d", "--seed", self.contacts["c"], "--seed", self.contacts["e"])
        self.converge(left + right, winning, 1)
        for label in left + right:
            check(self.status(label, sender)["nonce"] == 0, "spend nonce not restored")
            check(self.status(label, recipient)["balance"] == "0", "detached credit survived")

        # Abruptly stop a node on the winning side. Its persisted pool must be
        # usable offline and its mined block must flow back to all eight nodes.
        self.stop("h")
        final = self.run("mine", "--data", "h", "--to", miner)
        check(final["height"] == 98, "unexpected final height")
        self.start("h", "--seed", self.contacts["g"])
        self.converge(left + right, final, 0)
        expected = (ATOMS - amount - fee, amount, 97 * ATOMS + fee)
        for label in left + right:
            balances = tuple(int(self.status(label, addr)["balance"])
                             for addr in (sender, recipient, miner))
            check(balances == expected and sum(balances) == int(final["issued"]),
                  f"issuance mismatch at {label}")
            check(self.status(label, sender)["nonce"] == 1, "incorrect final nonce")

        self.stop("b")
        replay = self.run("audit", "--data", "b")
        check(replay["tip"] == final["tip"] and replay["state_root"] == final["state_root"],
              "cold audit mismatch")
        return {
            "mode": "loopback-devnet",
            "network": final["network"],
            "nodes": len(left + right),
            "partitions": [len(left), len(right)],
            "detached_blocks": losing["height"] - base["height"],
            "replacement_blocks": winning["height"] - base["height"],
            "height": final["height"],
            "tip": final["tip"],
            "state_root": final["state_root"],
            "issued": final["issued"],
            "pruned_through_before_reorg": compact["pruned_through"],
            "confirmed_payments_after_reorg": 1,
            "replayed": True,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="target/release/rld" + (".exe" if os.name == "nt" else ""))
    parser.add_argument("--signer", type=Path, help="separate wallet-enabled CLI for signing")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        trial = StabilityTrial(Path(args.binary).resolve(), Path(folder),
                               args.signer.resolve() if args.signer else None)
        try:
            print(json.dumps(trial.exercise(), indent=2))
        finally:
            for name in list(trial.nodes):
                trial.stop(name)
