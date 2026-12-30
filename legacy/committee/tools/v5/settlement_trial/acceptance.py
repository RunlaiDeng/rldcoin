"""Reproduce a public settlement from a supplied fixed S1 test vector.

No search. Check the actual seven checkpoints under both implementations,
rebuild all four legs via durable inboxes and independently audit the export.
"""
import argparse
from hashlib import sha256
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_budget
import budget
import capsule
import delivery
import exchange

require = budget.require


def check_public_work(sample, vector):
    # Independently verify the one published vector against the fixed
    # canonical template. The ledger still checks the signed Mint in full.
    require(sample["currency"] == vector["currency"] == audit_budget.CURRENCY
            and sample["network"] == "research" and sample["genesis"] == audit_budget.GENESIS
            and sample["work_profile"] == vector["work_profile"], "different work profile")
    check_public_body(sample,vector)


def check_public_body(sample,vector):
    """Recompute this one fixture after the caller pins its exact profile and genesis."""
    body = bytes.fromhex(sample["body"])
    require(body[-71:-39] == bytes(32) and body[-39:-34] == bytes.fromhex("1a6b49d200"),
            "unexpected public Mint template")
    body = body[:-47] + vector["nonce"].to_bytes(8, "big") + body[-39:]

    def field(tag):
        prefix = b"\x84" + bytes([96+len(tag)]) + tag + b"\x72RLD-PAYMENT-CTRL-5\x58\x20"
        return sha256(prefix + bytes.fromhex(vector["currency"]) + b"\x59" +
                      len(body).to_bytes(2, "big") + body).digest()

    computed = Argon2id(salt=field(b"RLD-WORK-SALT")[:16], length=32, iterations=3,
                        lanes=1, memory_cost=65536).derive(field(b"RLD-WORK-PASSWORD"))
    require(computed.hex() == vector["result"] and computed[:2] == bytes(2), "unexpected S1 work")


def run(tools, vector, root, expected=None):
    tools = tools.resolve(strict=True)
    n = vector["nonce"]
    require(type(n) is int and vector["currency"] == audit_budget.CURRENCY, "unrecognized fixture")
    nonce = budget.nonce_text(str(n))
    history = root / "result"
    src, dst = root / "src", root / "dst"
    env = {"RLD_PUBLIC_INVENTORY": str(src), "RLD_DESTINATION_INVENTORY": str(dst)}
    ref, opt = tools / "reference", tools / "candidate"

    def call(program, *args, negative=False):
        proc = subprocess.run([program,*args], cwd=root, env=env, timeout=1800,
                              stdin=subprocess.DEVNULL, capture_output=True)
        require(proc.returncode == (1 if negative else 0) and b"panicked" not in proc.stderr,
                f"{program.name} returned {proc.returncode} {proc.stderr[-500:]!r}")
        if negative:
            require(not proc.stdout, "invalid case produced a receipt")
        return proc.stdout

    check_public_work(budget.parse(call(ref / "settlement_trial", "sample")), vector)
    generation = call(opt / "settlement_trial", "replay", nonce, history)
    public = {k: capsule.bounded(history / k, budget.LIMITS[k]) for k in budget.HISTORY}
    for k, path in ((audit_budget.SOURCE,src), (audit_budget.DEST,dst)):
        public[k] = capsule.bounded(path, budget.LIMITS[k])
    for k, (size, sha) in audit_budget.FIXED.items():
        require(len(public[k]) == size and capsule.digest(public[k]).hex() == sha, "unknown research inputs")

    paths = [history / k for k in budget.HISTORY]
    original = call(ref / "verify_pair", *paths)
    candidate = call(opt / "verify_pair", *paths)
    require(original == candidate, "verifier disagreement")
    result = budget.check_result(public, generation, original)
    pins = budget.parse(public["policy.json"])
    require(pins["source_genesis"] == audit_budget.GENESIS, "wrong genesis")
    delivery.check_report(result, pins)
    inventory_pins = capsule.context(paths[0], src, dst)
    parts = tuple(public[k] for k in capsule.FILES)
    if expected:
        require(capsule.bounded(expected / "policy.json", 16384) == public["policy.json"], "policy mismatch")
        packet = capsule.bounded(expected / "transcript.bin", capsule.WIRE)
        require(capsule.decode(inventory_pins, packet) == parts, "published histories differ")
        if (expected / "cost.json").exists():
            costs = budget.parse(capsule.bounded(expected / "cost.json", 16 << 20))
            audit_budget.audit(costs, fixture=root, nonce=nonce)
            require(costs["settlement"] == result, "costs cover a different payment")

    # Sources of trust are independent of the sender. Exercise a wrong
    # payment amount, swapped inputs, truncation, and incorrect public keys.
    policy = root / "different.json"
    policy.write_text(json.dumps(dict(pins, recipient_atoms="87")))
    short = root / "incomplete"
    short.write_bytes(parts[1][:-1])
    for impl in (ref, opt):
        verify = impl / "verify_pair"
        call(verify, policy, *paths[1:], negative=True)
        call(verify, *paths[:2], paths[3], paths[2], negative=True)
        call(verify, *paths[:2], short, paths[3], negative=True)
        env["RLD_PUBLIC_INVENTORY"] = str(dst)
        try:
            call(verify, *paths, negative=True)
        finally:
            env["RLD_PUBLIC_INVENTORY"] = str(src)
    for k, path in zip(budget.HISTORY, paths, strict=True):
        require(path.read_bytes() == public[k], "altered public history")
    require(capsule.context(paths[0], src, dst) == inventory_pins, "altered pins")

    exchange_root, delivery_root = root / "exchange", root / "delivery"
    exchange_root.mkdir()
    delivery_root.mkdir()
    stages = exchange.exercise(opt, nonce, history, exchange_root)
    handoff = delivery.deliver(opt / "verify_pair", root, delivery_root)
    return dict(scope="isolated research benchmark", settlement=result, exchange=stages, delivery=handoff,
                independent_verifiers_agree=True, negative_verifier_cases=8,
                reproduced_published_histories=expected is not None, ledger_authority=False,
                mainnet=False, complete_succinct_proof=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("tools", type=Path, help="directory with reference/ and candidate/ binaries")
    parser.add_argument("vector", type=Path)
    parser.add_argument("--expected", type=Path, help="published public challenge and evidence directory")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        report = run(args.tools, budget.parse(capsule.bounded(args.vector, 4096)), Path(tmp), args.expected)
        print(json.dumps(report, indent=2))
