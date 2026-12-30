"""Validate checked-in public statements and proof bytes, with no generation or network."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import flow_policy
import order_policy


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(bin_dir):
    evidence = HERE / "evidence"
    pins = json.loads((evidence / "v5-native-host.json").read_bytes())["public_test_inventories"]
    require([x["count"] for x in pins] == [131073, 524292], "missing roster")
    rows = []
    for item in pins:
        n = item["count"]
        sample = evidence / f"order-{n}"
        require(order_policy.KEYS[n] == item["vk_sha256"] == digest(sample / "vk")
                and digest(sample / "claim") == item["claim_sha256"], "incorrect order pins")
        rows.append(("rld-check", sample, n))
    pay = evidence / "flow-16"
    require(digest(pay / "vk") == flow_policy.KEYS[16]
            and digest(pay / "claim") == "1c2b9751be90c36a140ac0b4a3a30e51a7a8947ab127c67335034fd41a58b41e"
            and digest(pay / "trace") == "ef7484bb01a6a6594bebec1d8a7c00458facc57a40c1dc69b0a7174ff357ef53",
            "incorrect payment pins")
    rows.append(("rld-flow-check", pay, 16))
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "changed"
        for binary, sample, n in rows:
            key, claim, proof = [sample / f for f in ("vk", "claim", "proof")]
            required = [key, claim, proof] + ([pay / "trace"] if sample == pay else [])
            sums = "".join(f"{digest(p)}  {p.name}\n" for p in required)
            require(sums == (sample / "SHA256SUMS").read_text(), "fixture checksums differ")

            def check(c, seal, expected):
                result = subprocess.run([bin_dir / binary, key, c, seal], capture_output=True, timeout=60)
                require(result.returncode == expected and b"panicked" not in result.stderr,
                        f"{binary} returned {result.returncode}, expected {expected}")

            check(claim, proof, 0)
            for data in (proof.read_bytes()[:-1], proof.read_bytes() + b"\0"):
                bad.write_bytes(data)
                check(claim, bad, 1)
            data = bytearray(claim.read_bytes())
            data[-1] ^= 1
            bad.write_bytes(data)
            check(bad, proof, 1)
            rejected = 3
            if binary == "rld-check":
                other = 524292 if n == 131073 else 131073
                check(claim, evidence / f"order-{other}" / "proof", 1)
                rejected += 1
            results.append(dict(vector=sample.name, count=n, proof_bytes=proof.stat().st_size,
                                proof_sha256=digest(proof), verified=True, rejected_changes=rejected))
    return dict(vectors=results, ledger_authority=False, full_payment_proved=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.bin_dir.resolve(strict=True)), indent=2))
