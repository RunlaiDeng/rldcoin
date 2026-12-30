"""Retire the original contact, then restart, mine, relay and cold-join over loopback.

The test uses the actual testnet profile, four temporary data directories and
fresh wallets. It neither contacts public peers nor writes observer evidence.
"""
import argparse
import json
import os
from pathlib import Path
import tempfile

from network_trial import ATOMS, Trial, check
from soak import NETWORK


def exercise(t):
    t.cmd.append("--testnet")
    net = t.run("network")
    check(net["network"] == NETWORK and net["testnet"] and not net["monetary"], "wrong profile")
    alice, bob, miner = [t.run("wallet", "--wallet", f, "--password-stdin",
                              password=True)["address"]
                         for f in ("alice.wallet", "bob.wallet", "miner.wallet")]
    # Neither successor is configured with the address of the other.
    t.start("a", "--mine-to", alice, "--blocks", "1")
    for name in "bc":
        t.start(name, "--seed", t.contacts["a"])

    def cached(name, other):
        file = t.root / name / "peers.json"
        return file.exists() and t.contacts[other] in json.loads(file.read_text())

    t.wait("mutual discovery", lambda: cached("b", "c") and cached("c", "b"))
    t.wait("first payment source", lambda: all(t.status(n, alice)["balance"] == str(ATOMS)
                                               for n in "abc"), timeout=240)
    first = t.status("c")
    for name in "abc":
        t.stop(name)
    # The first node never returns. Both survivors rely only on local hints.
    for name in "bc":
        t.start(name)
    t.wait("mutual reconnection", lambda: t.contacts["b"] in t.status("c")["peers"]
           and t.contacts["c"] in t.status("b")["peers"])

    def transfer(wallet, recipient, amount, relay, winner, group, height):
        fee = 17
        t.run("sign", "--wallet", wallet, "--password-stdin", "--to", recipient,
              "--amount", str(amount), "--fee", str(fee), "--nonce", "1", "--out", wallet + ".json",
              password=True)
        t.run("submit", "--peer", t.contacts[relay], "--input", wallet + ".json")
        t.wait("relay", lambda: all(t.status(n)["pending"] == 1 for n in group))
        t.stop(winner)
        t.start(winner, "--mine-to", miner, "--blocks", "1")
        t.wait("successor mining", lambda: t.status(winner)["height"] == height, timeout=240)
        tip = t.status(winner)
        t.wait("payment convergence", lambda: all(t.status(n)["tip"] == tip["tip"] for n in group))
        return tip

    second = transfer("alice.wallet", bob, ATOMS // 2, "b", "c", "bc", 2)
    # A new participant receives no snapshot, old seed or founder signature.
    t.start("d", "--seed", t.contacts["b"])
    t.wait("independent cold join", lambda: t.status("d")["tip"] == second["tip"])
    check(t.status("d", bob)["balance"] == str(ATOMS // 2), "cold join lost payment")
    final = transfer("bob.wallet", alice, ATOMS // 4, "d", "b", "bcd", 3)
    check(final["issued"] == str(3 * ATOMS)
          and int(final["total_work"]) == 3 * net["initial_difficulty"], "chain totals")
    for n in "bcd":
        a, b, m = (t.status(n, addr) for addr in (alice, bob, miner))
        check(a["nonce"] == b["nonce"] == 1 and m["nonce"] == 0 and m["pending"] == 0
              and int(a["balance"]) == 3 * ATOMS // 4 - 17
              and int(b["balance"]) == ATOMS // 4 - 17 and int(m["balance"]) == 2 * ATOMS + 34,
              f"unexpected settlement on {n}")
    t.stop("d")
    replay = t.run("audit", "--data", "d")
    check(all(replay[k] == final[k] for k in
              ("network", "height", "tip", "state_root", "issued", "total_work")), "cold replay")
    return dict(scope="loopback-testnet", network=NETWORK, original_last_tip=first["tip"],
                restarted_without_seeds=2, successor_miners=2, payments_after_exit=2,
                height=final["height"], tip=final["tip"], cold_join_audit=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default="target/release/rld" + (".exe" if os.name == "nt" else ""))
    parser.add_argument("--signer", type=Path, help="separate signing client for wallet-free nodes")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        trial = Trial(args.binary.resolve(), Path(folder), True,
                      args.signer.resolve() if args.signer else None)
        try:
            print(json.dumps(exercise(trial), indent=2))
        finally:
            for label in list(trial.nodes):
                trial.stop(label)
