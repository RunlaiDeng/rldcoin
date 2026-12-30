"""Bounded local test with real testnet costs. Never contacts a public peer."""
import argparse
import json
import os
from pathlib import Path
import tempfile
import threading
import time

from network_trial import ATOMS, Trial, check


def exercise(t):
    t.cmd += ["--testnet"]
    net = t.run("network")
    check(net["testnet"] and not net["monetary"] and not net["development"], "wrong preset")
    owner, recipient = [t.run("wallet", "--wallet", name, "--password-stdin",
                              password=True)["address"] for name in ("x.wallet", "y.wallet")]
    t.start("a", "--mine-to", owner, "--blocks", str(net["window"] + 1))
    reports = []

    def collect():
        for row in t.nodes["a"].stdout:
            report = json.loads(row)
            if report["event"] == "mined":
                reports.append(report)
                print("accepted", report["height"], flush=True)
                if report["height"] == net["window"] + 1:
                    break

    reader = threading.Thread(target=collect, daemon=True)
    reader.start()
    t.start("b", "--seed", t.contacts["a"])
    t.start("c", "--seed", t.contacts["b"])
    t.wait("first reward", lambda: t.status("c", owner)["height"] >= 1, 240)
    t.run("sign", "--wallet", "x.wallet", "--password-stdin", "--to", recipient,
          "--amount", str(ATOMS // 4), "--fee", "17", "--nonce", "1", "--out", "tx",
          password=True)
    t.run("submit", "--peer", t.contacts["c"], "--input", "tx")
    t.wait("payment", lambda: int(t.status("b", recipient)["balance"]) == ATOMS // 4, 300)
    t.stop("c")
    reader.join(timeout=1200)
    check(len(reports) == net["window"] + 1, "did not complete window")
    end = reports[-1]
    check(int(end["total_work"]) == net["initial_difficulty"] * net["window"] +
          reports[-2]["next_difficulty"], "retarget not applied")
    t.start("c", "--seed", t.contacts["b"])
    t.wait("convergence", lambda: all(t.status(k)["tip"] == end["tip"] for k in "abc"), 120)
    for k in "abc":
        a, b = t.status(k, owner), t.status(k, recipient)
        check(int(a["balance"]) + int(b["balance"]) == int(end["issued"]) == end["height"] * ATOMS
              and a["nonce"] == 1 and b["balance"] == str(ATOMS // 4) and
              a["state_root"] == b["state_root"] == end["state_root"], "ledger mismatch")
    t.stop("b")
    for mode in ["inspect", "audit"]:
        start = time.monotonic()
        check(t.run(mode, "--data", "b")["tip"] == end["tip"], "replay mismatch")
        print(mode, round(time.monotonic() - start, 3), "seconds")
    return dict(network=net["network"], local_nodes=3, height=end["height"], tip=end["tip"],
                initial=net["initial_difficulty"], next=reports[-2]["next_difficulty"],
                work=end["total_work"], issued=end["issued"], recovered=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="target/release/rld" + (".exe" if os.name == "nt" else ""))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        trial = Trial(Path(args.binary).resolve(), Path(folder), True)
        try:
            print(json.dumps(exercise(trial), indent=2))
        finally:
            for node in list(trial.nodes):
                trial.stop(node)
