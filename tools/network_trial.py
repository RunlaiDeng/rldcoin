"""Process-level open node test. Uses only loopback and disposable research wallets."""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

ATOMS = 10**24


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


class Trial:
    def __init__(self, binary, root, full_cost, signer=None):
        self.cmd = [str(binary)]
        self.signer = str(signer or binary)
        if not full_cost:
            self.cmd += ["--devnet", "process-test"]
        self.root = root
        self.password = secrets.token_urlsafe(32) + "\n"
        self.nodes = {}
        self.contacts = {}

    def run(self, *args, password=False):
        # An isolated key client can sign for a node built without wallet support.
        exe = self.signer if args[0] in ("wallet", "sign") else self.cmd[0]
        result = subprocess.run([exe, *self.cmd[1:], *args], cwd=self.root, encoding="utf-8",
                                input=self.password if password else None,
                                capture_output=True, timeout=180)
        check(result.returncode == 0, result.stderr)
        return json.loads(result.stdout.splitlines()[-1])

    def start(self, name, *args):
        listen = self.contacts.get(name, "127.0.0.1:0")
        p = subprocess.Popen([*self.cmd, "node", "--listen", listen, "--data", name, *args],
                             cwd=self.root, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                             text=True)
        self.nodes[name] = p
        line = p.stdout.readline()
        check(line, f"{name} did not start")
        self.contacts[name] = json.loads(line)["listen"]

    def stop(self, name):
        p = self.nodes.pop(name)
        p.kill()
        p.wait(timeout=10)
        p.stdout.close()

    def status(self, name, address=None):
        return self.run("status", "--peer", self.contacts[name],
                        *(["--address", address] if address else []))

    def wait(self, description, poll, timeout=45):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for name, p in self.nodes.items():
                check(p.poll() is None, f"{name} stopped")
            if poll():
                return
            time.sleep(0.15)
        raise RuntimeError(f"timeout waiting for {description}")

    def run_trial(self, fork):
        alice, bob, miner = [self.run("wallet", "--wallet", path, "--password-stdin",
                                     password=True)["address"]
                             for path in ("a.wallet", "b.wallet", "c.wallet")]
        # Keep serving after one local win. The miner sees an address only.
        self.start("a", "--mine-to", alice, "--blocks", "1")
        self.wait("online mining", lambda: self.status("a")["height"] == 1, timeout=180)
        first = self.status("a", alice)
        check(first["issued"] == str(ATOMS) == first["balance"], "first reward failed")
        self.start("b", "--seed", self.contacts["a"])
        self.start("c", "--seed", self.contacts["b"])
        self.wait("A and C to discover each other through B",
                  lambda: self.contacts["a"] in self.status("c")["peers"]
                  and self.status("c")["state_root"] == first["state_root"])
        self.wait("contact cache", lambda: (self.root / "c" / "peers.json").exists())
        self.stop("c")
        fee = 17
        amount = ATOMS // 4
        self.run("sign", "--wallet", "a.wallet", "--to", bob, "--amount", str(amount),
                 "--fee", str(fee), "--nonce", "1", "--password-stdin", "--out", "tx.json",
                 password=True)
        self.run("submit", "--peer", self.contacts["a"], "--input", "tx.json")
        self.wait("signed payment relay", lambda: self.status("b")["pending"] == 1)
        self.stop("b")
        # Even after a hard process stop, the transaction survives replay.
        second = self.run("mine", "--data", "b", "--to", miner)
        check(second["height"] == 2 and second["balance"] == str(ATOMS + fee), "fee settlement")
        self.run("export", "--data", "b", "--out", "paid.jsonl")
        paid = self.run("verify-branch", "--input", "paid.jsonl", "--expected-tip", second["tip"],
                        "--address", bob)
        check(paid["balance"] == str(amount) and paid["issued"] == str(2 * ATOMS)
              and paid["state_root"] == second["state_root"]
              and paid["finality"] == "probabilistic", "signed branch verification")
        self.start("b", "--seed", self.contacts["a"])
        self.start("c")  # No seed, no allowlist, only cached hints.
        self.wait("recovery from stored contacts",
                  lambda: all(self.status(x)["tip"] == second["tip"] for x in "abc"))
        for node in "abc":
            balances = [self.status(node, addr)["balance"] for addr in (alice, bob, miner)]
            check(list(map(int, balances)) == [ATOMS - amount - fee, amount, ATOMS + fee],
                  "incorrect payment distribution")
            check(self.status(node)["pending"] == 0, "confirmed transaction still pending")
        report = dict(network=second["network"], peers=3, payments=1, fee=fee,
                      height=2, tip=second["tip"], issued=second["issued"],
                      balance_sum=str(sum(map(int, balances))), recovered=True)
        if fork:
            # Separate miner, no invitation, distinct branch from genesis.
            stronger = self.run("mine", "--data", "d", "--blocks", "12", "--to", miner)
            self.start("d", "--seed", self.contacts["a"])
            self.wait("partition healing across multiple pages",
                      lambda: all(self.status(x)["tip"] == stronger["tip"] for x in "abcd"))
            check(self.status("a", bob)["balance"] == "0", "old debit survived reorg")
            check(self.status("b", alice)["nonce"] == 0, "orphan nonce survived reorg")
            check(self.status("c")["pending"] == 0, "unfunded transaction returned")
            report.update(reorg_height=stronger["height"], reorg_tip=stronger["tip"])
        self.stop("a")
        exported = self.run("export", "--data", "a", "--out", "branch.jsonl")
        imported = self.run("import", "--data", "offline", "--input", "branch.jsonl",
                            "--expected-tip", exported["tip"])
        check(imported["state_root"] == exported["state_root"], "archive mismatch")
        report["offline_tip"] = imported["tip"]
        return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="target/release/rld" + (".exe" if os.name == "nt" else ""))
    parser.add_argument("--signer", type=Path, help="separate wallet-enabled CLI for signing")
    parser.add_argument("--full-cost", action="store_true",
                        help="Default research PoW. Omit the extra low-cost fork scenario.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        trial = Trial(Path(args.binary).resolve(), Path(folder), args.full_cost,
                      args.signer.resolve() if args.signer else None)
        try:
            print(json.dumps(trial.run_trial(not args.full_cost), indent=2))
        finally:
            for label in list(trial.nodes):
                trial.stop(label)
