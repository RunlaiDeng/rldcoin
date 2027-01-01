"""Exercise the proposed rules end to end on disposable loopback peers. No monetary ledger."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

import check_freeze
import soak
from network_trial import ATOMS, Trial, check
from verify_release import CANDIDATE, MAINNET, profile


def be(n, size=8):
    return n.to_bytes(size, 'big')


def recompute(network, accounts, issued):
    # Independent full scan. The node uses incremental commitments.
    buckets = defaultdict(bytearray)
    for key, (balance, nonce) in sorted(accounts.items()):
        buckets[key[:4]] += key.encode() + be(balance, 16) + be(nonce)
    groups = defaultdict(bytearray)
    for key, rows in buckets.items():
        groups[key[:2]] += key[2:].encode() + sha256(b'RLD-V2-BUCKET' + rows).digest()
    branches = b''.join(key.encode() + sha256(b'RLD-V2-BRANCH\x01' + rows).digest()
                        for key, rows in groups.items())
    root = sha256(b'RLD-V2-BRANCH\x00' + branches).digest() if accounts else bytes(32)
    return sha256(b'RLD-OPEN-STATE-2' + be(len(network)) + network.encode()
                  + be(issued, 16) + be(len(accounts)) + root).hexdigest()


def compare_history(path, net, tip):
    header, *blocks = map(json.loads, path.read_bytes().splitlines())
    check(header["tip"] == tip["tip"] and len(blocks) == tip["height"], "export mismatch")
    accounts = defaultdict(lambda: [0, 0])
    work = issued = count = 0
    start = window = previous = net["start"]
    base = net["initial_difficulty"]
    for h, block in enumerate(blocks, 1):
        stamp = block["timestamp"]
        d = max(1, base >> min((stamp - previous) // 60, 48))
        check(block["difficulty"] == d, "incorrect delayed work")
        work += d
        new_base = d
        if h % 8 == 0:
            if d == base:
                if stamp - window < 60:
                    new_base = min(2**48, d * 2)
                elif stamp - window > 120:
                    new_base = max(1, d // 2)
            window = stamp
        base, previous = new_base, stamp
        fees = 0
        for tx in block["transactions"]:
            sender, recipient = tx["sender"], tx["recipient"]
            amount, fee = int(tx["amount"]), int(tx["fee"])
            check(accounts[sender][1] + 1 == tx["nonce"], "repeated payment")
            accounts[sender][0] -= amount + fee
            check(accounts[sender][0] >= 0, "negative balance")
            accounts[sender][1] += 1
            accounts[recipient][0] += amount
            fees += fee
            count += 1
        reward = ATOMS if issued < min(stamp - start + 1, 4_096_000_000) * ATOMS else 0
        issued += reward
        if reward + fees:
            accounts[block["miner"]][0] += reward + fees
        check(sum(a[0] for a in accounts.values()) == issued, "supply mismatch")
        check(block["state_root"] == recompute(net["network"], accounts, issued),
              f"independent root mismatch at {h}")
    check((int(tip["total_work"]), int(tip["issued"]), tip["next_difficulty"], count)
          == (work, issued, base, 4), "replay mismatch")
    return count


def observe_loopback(t, net, end, recipient):
    # Use the production probe path, but never create a public observation DB.
    binary = Path(t.cmd[0])
    start, network = net["start"], net["network"]
    check(soak.check_network(binary, start, network) == net, "observer profile mismatch")
    peers = [t.contacts[name] for name in "bcd"]
    try:
        soak.profile(binary, peers, start, network)
    except ValueError:
        pass
    else:
        raise RuntimeError("loopback accepted as public evidence")

    other = profile(CANDIDATE, start - 1, 64)
    check(soak.probe(binary, peers[0]) is None, "legacy testnet observer accepted a rehearsal peer")
    check(soak.probe(binary, peers[0], other["start"], other["network"]) is None,
          "observer accepted a different rehearsal")
    rows = [soak.probe(binary, peer, start, network) for peer in peers]
    agreed = soak.common(rows, network)
    expected = {k: end[k] for k in ("network", "height", "tip", "state_root", "issued", "total_work")}
    check(agreed == expected and rows == [expected] * len(peers), "rehearsal probe disagreement")
    utc = time.time_ns() // 10**6
    streak = soak.Streak().observe("loopback", utc, time.monotonic_ns() // 10**6, agreed, rows)
    sample = soak.summary(streak, utc, rows, agreed)
    check(sample["matching"] == 3 and sample["streak_samples"] == 1
          and not sample["completed_30_days"], "invalid local observation")
    for name in "bcd":
        status = t.status(name, recipient)
        check(all(status[k] == end[k] for k in ("tip", "accounts", "balance", "nonce")),
              f"rehearsal account mismatch on {name}")
    return sample


def exercise(t):
    check_freeze.verify()
    # Enough elapsed slots for a short fork, even on a very fast machine.
    start = int(time.time()) - 16
    plan = t.run("mainnet-plan", "--start", str(start))
    check(plan == profile(MAINNET, start, 64, plan=True), "independent production plan mismatch")
    t.cmd += ["--mainnet-candidate", str(start)]
    net = t.run("network")
    check(net == profile(CANDIDATE, start, 64) and net["network"] != plan["network"]
          and not net["monetary"], "unexpected rehearsal domain")
    alice = t.run("wallet", "--wallet", "a.key", "--password-stdin", password=True)["address"]
    bob = t.run("wallet", "--wallet", "b.key", "--suite", "slh-dsa-sha2-192s",
                "--password-stdin", password=True)["address"]
    miner = "a1" * 32

    def pay(src, dest, amount, nonce, filename):
        t.run("sign", "--wallet", src, "--password-stdin", "--to", dest, "--amount",
              str(amount), "--fee", "17", "--nonce", str(nonce), "--out", filename, password=True)
        t.run("submit", "--peer", t.contacts["a"], "--input", filename)

    def mine(count, height):
        t.wait("payment relay", lambda: t.status("b")["pending"] == count, timeout=90)
        t.stop("b")
        t.start("b", "--seed", t.contacts["a"], "--mine-to", miner, "--blocks", "1")
        t.wait("connected work", lambda: t.status("a")["height"] == height and
               t.status("a")["tip"] == t.status("b")["tip"], timeout=180)

    t.start("a")
    t.start("b", "--seed", t.contacts["a"], "--mine-to", alice, "--blocks", "1")
    t.wait("genesis sync", lambda: t.status("a", alice)["balance"] == str(ATOMS), timeout=180)
    pay("a.key", bob, ATOMS // 2, 1, "move.json")
    mine(1, 2)
    pay("b.key", alice, ATOMS // 4, 1, "spend.json")
    pay("a.key", bob, 101, 2, "coexist.json")
    mine(2, 3)
    check(int(t.status("a", bob)["balance"]) == ATOMS // 4 - 17 + 101, "migration")
    # Save the common prefix. D receives no contact cache or pending transfers.
    t.stop("b")
    base = t.run("export", "--data", "b", "--out", "prefix.jsonl")
    t.run("import", "--input", "prefix.jsonl", "--expected-tip", base["tip"], "--data", "d")
    t.start("b", "--seed", t.contacts["a"])
    pay("a.key", bob, 51, 3, "requeued.json")
    mine(1, 4)
    displaced = t.status("a")
    stronger = t.run("mine", "--data", "d", "--blocks", "4", "--to", "de" * 32)
    check(int(stronger["total_work"]) > int(displaced["total_work"]), "expected heavier branch")
    t.start("d", "--seed", t.contacts["a"])
    t.wait("rollback and return to pool", lambda: all(t.status(n)["tip"] == stronger["tip"]
           and t.status(n)["pending"] == 1 for n in "ab"), timeout=120)
    check(t.status("a", alice)["nonce"] == 2, "displaced nonce survived")
    t.stop("d")
    mine(1, 8)
    check(t.status("a", alice)["nonce"] == 3 and t.status("b")["pending"] == 0, "reconfirmation")
    # Retire the first peer, bootstrap an empty node from one survivor.
    t.stop("a")
    t.start("c", "--seed", t.contacts["b"])
    t.wait("cold sync", lambda: t.status("c")["height"] == 8, timeout=120)
    t.stop("b")
    t.start("b", "--seed", t.contacts["c"], "--mine-to", miner, "--blocks", "1")
    t.wait("independent extension", lambda: t.status("c")["height"] == 9, timeout=180)
    end = t.status("c", bob)
    check(int(end["balance"]) == ATOMS // 4 - 17 + 152 and end["nonce"] == 1, "final balance")
    # Rejoin the owner of the competing branch after the initial peer is gone.
    t.start("d", "--seed", t.contacts["c"])
    t.wait("rejoin for observation", lambda: t.status("d")["tip"] == end["tip"], timeout=120)
    sample = observe_loopback(t, net, end, bob)
    for name in "bcd":
        t.stop(name)
    t.run("backup", "--data", "b", "--out", "history.backup")
    db = t.run("recover", "--source", "b", "--use-stored-tip", "--data", "single")
    backup = t.run("recover", "--source", "history.backup", "--expected-tip", end["tip"],
                   "--data", "restored")
    cold = t.run("audit", "--data", "c")
    t.run("export", "--data", "single", "--out", "ledger.jsonl")
    replay = t.run("verify-branch", "--expected-tip", end["tip"], "--input", "ledger.jsonl")
    for report in (db, backup, cold, replay):
        for key in ("tip", "state_root", "issued", "total_work", "network", "height"):
            check(report[key] == end[key], f"restored {key}")
    paid = compare_history(t.root / "ledger.jsonl", net, end)
    reject = subprocess.run([t.cmd[0], "--testnet", "verify-branch", "--input", "ledger.jsonl",
                             "--expected-tip", end["tip"]], cwd=t.root, capture_output=True, timeout=30)
    check(reject.returncode != 0 and b"archive network mismatch" in reject.stderr, "cross-domain import")
    return dict(scope="loopback", monetary=False, domain=net["domain"], height=end["height"],
                peers=4, tip=end["tip"], issued=end["issued"], transfers=paid,
                loopback_observation=sample,
                slh_spend=True, fork_reconfirmed_once=True, bootstrap_retired=True,
                roots_recomputed=end["height"], single_archive=True, backup=True)


def upgrade(previous, binary):
    # The previous client has already produced a signed branch, a side fork,
    # a full database, an independent backup and a canonical branch export.
    current = Trial(binary, previous.root, True)
    current.cmd.extend(previous.cmd[1:])
    original = previous.run("audit", "--data", "b")

    def compare(row):
        for key in ("tip", "state_root", "issued", "total_work", "network", "height", "accounts"):
            check(row[key] == original[key], f"migration changed {key}")

    compare(current.run("audit", "--data", "b"))
    packed = current.run("repack", "--data", "b")
    compare(packed)
    stats = packed["archive"]
    check(stats["packed_accounts"] == original["accounts"] and
          stats["packed_forks"] == stats["blocks"] > original["height"], "incomplete migration")
    again = current.run("repack", "--data", "b")["archive"]
    check(again["packed_accounts"] == again["packed_forks"] == 0, "migration repeated")
    compare(current.run("audit", "--data", "b"))
    current.run("backup", "--data", "b", "--out", "after.backup")
    current.run("export", "--data", "b", "--out", "after.jsonl")
    for old, new in [("history.backup", "after.backup"), ("ledger.jsonl", "after.jsonl")]:
        check((current.root / old).read_bytes() == (current.root / new).read_bytes(),
              f"portable data changed: {old}")
    compare(previous.run("recover", "--source", "after.backup", "--expected-tip", original["tip"],
                         "--data", "old-from-backup"))
    compare(current.run("recover", "--source", "history.backup", "--expected-tip", original["tip"],
                        "--data", "new-from-backup"))
    return dict(**stats, second_pass_conversions=0, identical_backup=True, identical_export=True,
                bidirectional_portable_recovery=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default="target/release/rld" + (".exe" if os.name == "nt" else ""))
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--signer", type=Path)
    choice.add_argument("--previous", type=Path,
                        help="create the initial rehearsal ledger with the e78f2b08 wallet-enabled client")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        trial = Trial((args.previous or args.binary).resolve(), Path(folder), True,
                      args.signer.resolve() if args.signer else None)
        try:
            result = exercise(trial)
            if args.previous:
                result["migration"] = upgrade(trial, args.binary.resolve())
            print(json.dumps(result, indent=2))
        finally:
            for label in list(trial.nodes):
                trial.stop(label)
