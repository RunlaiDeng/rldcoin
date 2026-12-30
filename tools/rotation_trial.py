"""Exercise only the isolated non-monetary key upgrade, locally, at full PoW cost."""
import argparse
import json
import os
from pathlib import Path
import tempfile

from network_trial import ATOMS, Trial, check

ROTATION = "a6e719ee457249043be025b8d5f57bfb23c1f5bfd6eb233f72ab9bc19e67f426"


def exercise(t):
    t.cmd.append("--rotation")
    profile = t.run("network")
    check(profile["network"] == ROTATION and not profile["monetary"]
          and profile["additional_spending"]["from_height"] == 3, "rotation profile")
    original, new = [t.run("wallet", "--wallet", f, "--suite", "ml-dsa-" + code,
                           "--password-stdin", password=True)["address"]
                     for f, code in [("old.wallet", "65"), ("new.wallet", "87")]]
    miner = "12" * 32
    # An address is an opaque commitment. Pay the fresh address from the old key
    # in block 2. Only from block 3 may the second suite authorize a debit.
    t.run("mine", "--data", "a", "--to", original)
    t.start("a")
    t.start("b", "--seed", t.contacts["a"])
    t.wait("first block", lambda: t.status("b")["height"] == 1)

    def pay(f, key, dest, amount, nonce):
        t.run("sign", "--wallet", key, "--password-stdin", "--to", dest,
              "--amount", str(amount), "--fee", "17", "--nonce", str(nonce),
              "--out", f, password=True)
        t.run("submit", "--peer", t.contacts["a"], "--input", f)

    def confirm(count):
        t.wait("relay", lambda: t.status("b")["pending"] == count)
        t.stop("b")
        block = t.run("mine", "--data", "b", "--to", miner)
        t.start("b", "--seed", t.contacts["a"])
        t.wait("convergence", lambda: t.status("a")["tip"] == block["tip"])
        return block

    pay("move.json", "old.wallet", new, ATOMS // 2, 1)
    check(confirm(1)["height"] == 2, "missing original payment")
    pay("spend.json", "new.wallet", original, ATOMS // 4, 1)
    pay("coexist.json", "old.wallet", new, 101, 2)
    third = confirm(2)
    check(third["height"] == 3 and third["issued"] == str(3 * ATOMS), "issuance")
    for name in ("a", "b"):
        check(int(t.status(name, new)["balance"]) == ATOMS // 4 - 17 + 101, "new balance")
        check(int(t.status(name, original)["balance"]) == 3 * ATOMS // 4 - 34 - 101, "old balance")
        check(int(t.status(name, miner)["balance"]) == 2 * ATOMS + 51, "fees")
        t.stop(name)
    t.run("backup", "--data", "a", "--out", "history.backup")
    restored = t.run("recover", "--source", "history.backup", "--expected-tip",
                     third["tip"], "--data", "restored")
    t.run("export", "--data", "restored", "--out", "branch.jsonl")
    replay = t.run("verify-branch", "--expected-tip", third["tip"], "--input", "branch.jsonl")
    for key in ("tip", "state_root", "total_work", "issued"):
        check(third[key] == restored[key] == replay[key], "upgrade replay " + key)
    return dict(network=ROTATION, height=3, suite_migration="65 to 87",
                legacy_payment=True, mixed_block=True, restored=True, tip=third["tip"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default="target/release/rld" + (".exe" if os.name == "nt" else ""))
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        trial = Trial(args.binary.resolve(), Path(folder), True,
                      args.signer.resolve() if args.signer else None)
        try:
            print(json.dumps(exercise(trial), indent=2))
        finally:
            for label in list(trial.nodes):
                trial.stop(label)
