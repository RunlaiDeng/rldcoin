"""Check the joint proof against the exact votes of two locally pinned, signed histories.

Only the transcript and proof are sender inputs. Recompute the balance public
inputs, the eight public path statements and the verification key locally.
The receiver must still check work, signatures, and both ledgers in full.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

V5 = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(V5 / "dual_balance"), str(V5)]
import audit
import budget
import capsule
from membership import verify as member

TAG = b"RLD-V5-VOTES-BALANCE-1"
VK = "24586be830bbcd86eabd8d6f9d80d1203397766864504551c8aee8edfec62147"
require, digest = budget.require, capsule.digest
read = capsule.bounded


def run(*cmd, root, reject=False):
    env = {"RAYON_NUM_THREADS": "4", "RUST_MIN_STACK": "33554432",
           "RLD_PUBLIC_INVENTORY": str(root/"src"), "RLD_DESTINATION_INVENTORY": str(root/"dst")}
    proc = subprocess.run(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=1800)
    require(proc.returncode == (1 if reject else 0) and b"panicked" not in proc.stderr,
            f"unexpected result from {str(cmd[0])}: {proc.stderr[-400:]!r}")
    return proc.stdout


def claims(pins, currency, openings):
    require(len(openings) == 8*712 and currency.startswith(b"\x8e\x58\x20"), "unexpected signer export")
    result = []
    for i in range(8):
        row = openings[712*i:712*(i+1)]
        domain = currency[3:35].hex() if i < 6 else pins["destination"]
        cfg = pins["source_configuration" if i < 6 else "destination_configuration"]
        pool, slot = int(i == 5), i if i < 5 else 0 if i == 5 else i-6
        claim = member.local_claim(row, [pins["currency"],domain,cfg], pool, slot, row[136:168].hex())
        require(claim.startswith(member.check.TAG) and len(claim) == len(member.check.TAG)+232,
                "unexpected membership statement")
        result.append(claim[len(member.check.TAG):])
    return result


def locally_verified(args, root):
    p, src, dst = paths = [root / name for name in ("pins", "src", "dst")]
    for copy, original, limit in zip(paths, (args.policy, args.source_inventory, args.destination_inventory),
                                     (16384, 20 << 20, 20 << 20), strict=True):
        copy.write_bytes(read(original, limit))
    local = capsule.context(*paths)
    packet = read(args.packet, capsule.WIRE)
    parts = capsule.decode(local, packet)
    for name, part in zip(capsule.FILES, parts, strict=True):
        (root / name).write_bytes(part)
    pins = budget.parse(p.read_bytes())
    rows = root / "votes"
    signed = budget.parse(run(args.signers.resolve(strict=True), p, *capsule.FILES, rows, root=root))
    require(capsule.context(*paths) == local, "changed local pins")
    balance = audit.statement(pins, local, parts, signed)
    votes = read(rows, 8*712)
    expected = TAG + balance[len(audit.TAG):] + b"".join(claims(pins, parts[0], votes))
    require(len(expected) == len(TAG) + 2288, "joint claim length")
    return expected, votes, digest(packet), signed


def verify(args, root):
    tools = args.tools.resolve(strict=True)
    expected, votes, packet_id, signed = locally_verified(args, root)
    claim, key, seal, wrong = [root / n for n in ("statement", "vk", "proof", "wrong")]
    claim.write_bytes(expected)
    compiler, checker = tools / "rld-settlement", tools / "rld-settlement-check"
    if args.key is None:
        run(compiler, "key", key, root=root)
    else:
        key.write_bytes(read(args.key, 1 << 20))
    require(digest(read(key, 1 << 20)).hex() == VK, "unrecognized joint key")
    if args.create:
        require(args.balance and (args.members or args.path_tool), "children missing")
        children = [root / "balance"]
        children[0].write_bytes(read(args.balance, 1 << 20))
        for i in range(8):
            child = root / f"member{i}"
            if args.members:
                child.write_bytes(read(args.members / f"proof{i}", 1 << 20))
            else:
                w = root / f"path{i}"
                w.write_bytes(votes[712*i:712*(i+1)])
                run(args.path_tool.resolve(strict=True), "prove", w, child, root=root)
            children.append(child)
        run(compiler, "prove", *children, seal, root=root)
    else:
        require(not (args.balance or args.members or args.path_tool), "no children needed for verification")
        seal.write_bytes(read(args.proof, 1 << 20))
    run(checker, key, claim, seal, root=root)
    raw = read(seal, 1 << 20)
    # Different ticket, value, state root, or any changed vote key.
    offsets = [96, 143, 176, 288] + [432 + 232*i + 136 for i in range(8)]
    for n in offsets:
        i = len(TAG) + n
        wrong.write_bytes(expected[:i] + bytes([expected[i] ^ 1]) + expected[i+1:])
        run(checker, key, wrong, seal, reject=True, root=root)
    wrong.write_bytes(raw+b"\0")
    run(checker, key, claim, wrong, reject=True, root=root)
    if args.create:
        with args.proof.open("xb") as out:
            out.write(raw)
    return dict(profile=TAG.decode(), proof_bytes=len(raw), proof_sha256=digest(raw).hex(),
                verifier_key_sha256=VK, claim_sha256=digest(expected).hex(), packet_sha256=packet_id.hex(),
                signed_paths_sha256=digest(votes).hex(), source_native_slots=5, source_controller_slots=1,
                destination_native_slots=2, negative_tests=len(offsets)+1,
                source_export=signed["source_export"], destination_tip=signed["destination_tip"],
                replayed_both_histories=True, verified_openings_and_balances=True,
                succinct_ledger_execution=False, ledger_authority=False, full_proof_cost_evaluated=False)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("tools", "signers", "policy", "source_inventory", "destination_inventory", "packet", "proof"):
        ap.add_argument(name, type=Path)
    ap.add_argument("--key", type=Path, help="local key with pinned SHA-256, otherwise regenerate")
    ap.add_argument("--create", action="store_true")
    ap.add_argument("--balance", type=Path)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--members", type=Path, help="eight precomputed proof files named proof0 through proof7")
    group.add_argument("--path-tool", type=Path, help="build eight path proofs from the verified signatures")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(verify(ap.parse_args(), Path(tmp)), indent=2))
