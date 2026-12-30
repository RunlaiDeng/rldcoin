"""Attach a dual balance proof to independently replayed, pinned research histories.

Always verify signed histories first. The arithmetic proof alone has no
authority. No key, policy, statement or output identifier is supplied by the prover.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "settlement_trial"))
import budget
from capsule import FILES, TAG as TRANSPORT, WIRE, bounded, context, decode, digest, replay

TAG = b"RLD-V5-DUAL-BALANCE-1"
VK = "ab6193e45fa9384b8263903ceec7e2071a565ccf3fc92b9456d882055891e136"
require = budget.require


def statement(pins, local, histories, result):
    budget.check_verification(pins, result)
    money = result["amounts"]
    anchor = digest(TAG + TRANSPORT + b"".join(local) + b"".join(map(digest, histories)))

    def ident(name):
        return bytes.fromhex(pins[name])

    def atoms(key):
        return int(money[key + "_atoms"]).to_bytes(16, "big")

    raw = (TAG + anchor + ident("currency") + ident("controller") + ident("ticket_digest")
           + atoms("destination_credit") + ident("s5") + bytes.fromhex(result["source_root"])
           + atoms("issued") + atoms("source_unspent") + atoms("source_service")
           + ident("d2") + bytes.fromhex(result["destination_root"])
           + bytes.fromhex(money["recipient_output"]) + bytes.fromhex(money["destination_fee_output"])
           + atoms("destination_issued") + atoms("recipient") + atoms("destination_fee"))
    require(len(raw) == len(TAG) + 432, "invalid statement")
    return raw


def prove_or_check(tools, claim, root, existing=None):
    tools = tools.resolve(strict=True)
    compiler, verifier = tools / "rld-balance", tools / "rld-balance-check"
    expected, vk, s, d, proof = [root / name for name in ("claim", "key", "s", "d", "proof")]
    expected.write_bytes(claim)
    sizes = {}

    def invoke(*args, refuse=False):
        r = subprocess.run(args, cwd=root, env={"RAYON_NUM_THREADS": "4", "RUST_MIN_STACK": "16777216"},
                           capture_output=True, stdin=subprocess.DEVNULL, timeout=600)
        require(r.returncode == (1 if refuse else 0) and b"panicked" not in r.stderr,
                f"unexpected arithmetic result {r.returncode} {r.stderr[-300:]!r}")

    invoke(compiler, "key", vk)
    require(digest(bounded(vk, 1 << 20)).hex() == VK, "unrecognized balance circuit")
    if existing is None:
        invoke(compiler, "source", expected, s)
        invoke(compiler, "destination", expected, d)
        invoke(compiler, "aggregate", s, d, proof)
        sizes = dict(source_bytes=s.stat().st_size, destination_bytes=d.stat().st_size)
    else:
        proof.write_bytes(existing)
    seal = bounded(proof, 1 << 20)
    invoke(verifier, vk, expected, proof)
    wrong = root / "wrong"
    for index in (len(TAG), len(TAG)+32*3, len(TAG)+143, len(claim)-1):
        wrong.write_bytes(claim[:index] + bytes([claim[index] ^ 1]) + claim[index+1:])
        invoke(verifier, vk, wrong, proof, refuse=True)
    wrong.write_bytes(seal + b"\0")
    invoke(verifier, vk, expected, wrong, refuse=True)
    return seal, dict(profile=TAG.decode(), verifier_key_sha256=VK, statement_sha256=digest(claim).hex(),
                      proof_bytes=len(seal), proof_sha256=digest(seal).hex(), negative_checks=5, **sizes)


def audit(args, root):
    snapshot = [root / name for name in ("pins", "src", "dst")]
    for f, path, limit in zip(snapshot, (args.policy, args.source_inventory, args.destination_inventory),
                              (16384, 20 << 20, 20 << 20), strict=True):
        f.write_bytes(bounded(path, limit))
    packet = bounded(args.packet, WIRE)
    report = replay(args.verifier, *snapshot, packet)
    local = context(*snapshot)
    pins = budget.parse(snapshot[0].read_bytes())
    histories = decode(local, packet)
    require(len(histories) == len(FILES), "missing history")
    claim = statement(pins, local, histories, report["settlement"])
    existing = None if args.create else bounded(args.proof, 1 << 20)
    seal, result = prove_or_check(args.tools, claim, root, existing)
    if args.create:
        with args.proof.open("xb") as file:
            file.write(seal)
    return dict(**result, packet_sha256=report["packet_sha256"], both_histories_replayed=True,
                compressed_full_execution=False, ledger_authority=False, proof_cost_target_evaluated=False)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("tools", "verifier", "policy", "source_inventory", "destination_inventory", "packet", "proof"):
        ap.add_argument(key, type=Path)
    ap.add_argument("--create", action="store_true", help="create a new proof instead of verifying one")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(audit(ap.parse_args(), Path(tmp)), indent=2))
