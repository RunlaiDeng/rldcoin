"""Prove a synthetic four-row arithmetic trace with the public inventory's exact descriptor.

This is a circuit test only. There is no signed CBOR ledger matching the arithmetic.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from combined_policy import PROFILE, digest, keys, require, statement
sys.path.insert(0, str(HERE.parent / "transitions"))
from smoke import TAG as FLOW, sample


def execute(*cmd, ok=True):
    result = subprocess.run(cmd, capture_output=True, timeout=900)
    if result.returncode != (0 if ok else 1) or b"panicked" in result.stderr:
        raise RuntimeError((cmd, result.returncode, result.stderr[-800:]))


def test(binary, out, validators, proof):
    out.mkdir(mode=0o700)
    evidence = HERE.parent / "evidence"
    row, = (p for p in json.loads((evidence / "v5-native-host.json").read_text())["public_test_inventories"]
            if p["validators"] == validators)
    pins = [row["test_" + k] for k in ("currency", "domain", "configuration")]
    n, m = row["count"], 4
    order = evidence / f"order-{n}"
    require(digest(order / "claim") == row["claim_sha256"], "order fixture")
    trace = bytearray(sample())
    for i in range(m):
        pos = len(FLOW) + i * 564
        trace[pos:pos+96] = bytes.fromhex("".join(pins))
    pins.append(trace[pos+160:pos+192].hex())
    (out / "trace").write_bytes(trace)
    flow = binary / "rld-flow"
    root = binary / "rld-combined"
    checker = binary / "rld-combined-check"
    execute(flow, "claim", out / "trace", out / "flow.claim")
    execute(flow, "prove", out / "trace", out / "flow.proof")
    expected = statement((order / "claim").read_bytes(), (out / "flow.claim").read_bytes(), pins, n, m)
    (out / "claim").write_bytes(expected)
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        trusted, worker = base / "trusted", base / "worker"
        execute(root, "key", str(n), str(m), trusted)
        key_digest = keys(trusted, n, m)
        execute(binary / "rld-check", trusted / "order.vk", order / "claim", proof)
        execute(binary / "rld-check", trusted / "order.vk", order / "claim", order / "proof", ok=False)
        execute(binary / "rld-check", order / "vk", order / "claim", proof, ok=False)
        execute(binary / "rld-flow-check", trusted / "flow.vk", out / "flow.claim", out / "flow.proof")
        execute(root, "prove", str(n), str(m), proof, out / "flow.proof", out / "trace", worker)
        require(keys(worker, n, m) == key_digest, "unreproducible parent key")
        for src, name in [(trusted, "vk"), (worker, "proof")]:
            (out / name).write_bytes((src / name).read_bytes())
        execute(checker, out / "vk", out / "claim", out / "proof")
        bad = base / "altered"
        for offset in [0, 22, 215, -249, -1]:
            altered = bytearray(expected)
            altered[offset] ^= 1
            bad.write_bytes(altered)
            execute(checker, out / "vk", bad, out / "proof", ok=False)
        seal = (out / "proof").read_bytes()
        for altered in [seal[:-1], seal + b"!", (out / "flow.proof").read_bytes()]:
            bad.write_bytes(altered)
            execute(checker, out / "vk", out / "claim", bad, ok=False)
        # Both child proofs are individually valid. The foreign flow opens a
        # different currency/configuration. Its admission SHA-256 must not match.
        foreign = evidence / "flow-16"
        execute(root, "prove", str(n), "16", proof, foreign / "proof", foreign / "trace",
                base / "mixed", ok=False)
        require(not (base / "mixed").exists(), "foreign currency produced a proof")
    result = dict(profile=PROFILE, roster=n, steps=m, pins=pins, width=2048,
                  order_proof_sha256=digest(proof), standard_order_rejected=True,
                  proof_bytes=len(seal), sha256=digest(out / "proof"), key_sha256=key_digest,
                  claim_sha256=digest(out / "claim"), foreign_trace_rejected=True,
                  synthetic_payment=True, ledger_authority=False, signed_history_replayed=False)
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--validators", type=int, choices=(1, 4), required=True)
    p.add_argument("--order-proof", type=Path, required=True)
    a = p.parse_args()
    test(a.binary.resolve(strict=True), a.out, a.validators, a.order_proof.resolve(strict=True))
