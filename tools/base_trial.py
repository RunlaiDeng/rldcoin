"""Exercise issuance, single-copy recovery and standalone replay without a wallet or peers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


MINER = "ab" * 32
DOMAIN = "foundation"
BLOCKS = 33  # Include the first difficulty change.


def exercise(root, node, writer):
    def run(binary, *args, domain=DOMAIN, reject=False):
        cmd = [binary, "--devnet", domain, "--start", "1", *args]
        p = subprocess.run(cmd, cwd=root, timeout=120, capture_output=True, text=True)
        if reject:
            if p.returncode != 1 or p.stdout:
                raise RuntimeError(f"expected rejection of {cmd}: {p.stdout} {p.stderr}")
            return
        if p.returncode:
            raise RuntimeError(f"{cmd} failed: {p.stderr}")
        return json.loads(p.stdout.splitlines()[-1])

    run(writer, "mine", "--data", "sole", "--to", MINER, "--blocks", str(BLOCKS))
    ref = run(writer, "audit", "--data", "sole", "--address", MINER)
    if (ref["height"] != BLOCKS or ref["issued"] != str(BLOCKS * 10**24)
            or ref["balance"] != ref["issued"]):
        raise ValueError("unexpected supply or miner balance")

    def compare(report):
        for key in ("network", "height", "tip", "state_root", "issued", "total_work", "balance"):
            if report[key] != ref[key]:
                raise ValueError(f"{key} differs from source audit")

    run(writer, "backup", "--data", "sole", "--out", "backup.rlda")
    run(writer, "export", "--data", "sole", "--out", "branch.jsonl")

    def fingerprints():
        return {p: hashlib.sha256((root / p).read_bytes()).digest()
                for p in ("sole/ledger.redb", "backup.rlda", "branch.jsonl")}

    original = fingerprints()
    for source, target, proof in (
        ("sole", "from-db", ["--use-stored-tip"]),
        ("backup.rlda", "from-file", ["--expected-tip", ref["tip"]]),
    ):
        restored = run(node, "recover", "--source", source, "--data", target, *proof)
        if restored["archive"]["blocks"] != BLOCKS:
            raise ValueError(f"missing blocks after recovery from {source}")
        compare(run(node, "audit", "--data", target, "--address", MINER))

    verify = ("verify-branch", "--input", "branch.jsonl", "--address", MINER, "--expected-tip")
    compare(run(node, *verify, ref["tip"]))
    run(node, *verify, ref["network"], reject=True)  # Valid ID, wrong height.
    run(node, *verify, ref["tip"], domain="elsewhere", reject=True)
    if fingerprints() != original or (root / "var").exists():
        raise ValueError("source changed or an implicit ledger was created")
    print(json.dumps(dict(height=BLOCKS, issued=ref["issued"], tip=ref["tip"],
                          restored=["database", "portable"], branch_verified=True)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path,
                        default="target/release/rld" + (".exe" if os.name == "nt" else ""))
    parser.add_argument("--previous", type=Path, help="older CLI that supports backup and export")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp).resolve(), args.node.resolve(), (args.previous or args.node).resolve())
