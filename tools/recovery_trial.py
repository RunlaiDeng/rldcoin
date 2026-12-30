"""Crash/restart checks for isolated development ledgers, with optional v1 migration."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

MINER = "ab" * 32


def run(binary, root, previous):
    data = root / "ledger"

    def command(exe):
        return [str(exe), "--devnet", "durability", "--start", "1"]

    def invoke(exe, *args):
        p = subprocess.run(command(exe) + list(args), cwd=root, check=True, timeout=120,
                           stdout=subprocess.PIPE, text=True)
        return json.loads(p.stdout.splitlines()[-1])

    if previous:
        before = invoke(previous, "mine", "--data", str(data), "--to", MINER, "--blocks", "40")
        now = invoke(binary, "audit", "--data", str(data))
        for key in ("tip", "height", "network", "state_root", "issued", "total_work"):
            if before[key] != now[key]:
                raise ValueError(f"changed during import: {key}")
        print("migrated", now["height"], "blocks from original journal")
    for number in range(1, 6):
        cmd = command(binary) + ["mine", "--data", str(data), "--to", MINER, "--blocks", "64"]
        with subprocess.Popen(cmd, cwd=root, stdout=subprocess.PIPE, text=True) as worker:
            try:
                for _ in range(8):
                    last = json.loads(worker.stdout.readline())
            finally:
                worker.kill()
                worker.wait(timeout=15)
        fast = invoke(binary, "inspect", "--data", str(data))
        full = invoke(binary, "audit", "--data", str(data))
        for key in ("tip", "height", "network", "state_root", "issued", "total_work"):
            if fast[key] != full[key]:
                raise ValueError(f"restart audit differs on {key}")
        if not last["height"] <= full["height"] <= last["height"] + 56:
            raise ValueError("lost a committed block on restart")
        if int(full["issued"]) != full["height"] * 10**24:
            raise ValueError("unexpected issuance")
        print("restart", number, "verified", full["height"])


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--binary", type=Path, default="target/release/rld" + (".exe" if os.name == "nt" else ""))
    a.add_argument("--previous", type=Path, help="optional original open-research binary")
    args = a.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        run(args.binary.resolve(), Path(tmp), args.previous.resolve() if args.previous else None)
