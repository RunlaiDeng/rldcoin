"""Receiver for one pinned seven-checkpoint research history.

Local policy, inventories and binaries are trusted. The sender supplies just
the compressed histories and the final recursive proof. Always replay both.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

V5 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(V5))
from settlement_proof import verify as joint

TAG = b"RLD-V5-LEDGER-TRACE-1"
VK = "6786fe507a0984e823256bfc8b7b8140c6640199772659185ab7a721d9544062"
OPENINGS, PRIOR, ROW = 8 * 712, 2288, 468
require, digest, read, run = joint.require, joint.digest, joint.read, joint.run
capsule, budget = joint.capsule, joint.budget


def validate_rows(raw, pins, source_domain, signed):
    """Rebuild the exact canonical headers and monetary schedule separately."""
    require(len(raw) == 7 * ROW, "wrong trace length")
    rows = [raw[i:i+ROW] for i in range(0, len(raw), ROW)]
    ids = [r[256:288] for r in rows]
    zero = bytes(32)
    cross = [zero, zero, zero, ids[5], ids[3], ids[2], ids[3]]
    reward = budget.REWARD
    for i, row in enumerate(rows):
        c, domain, previous, old, new, batch, cfg, material, identifier = (
            row[j:j+32] for j in range(0, 288, 32))
        height = int.from_bytes(row[288:292], "big")
        side = "source" if i < 5 else "destination"
        require(height == (i+1 if i < 5 else i-4), "wrong sequence")
        require(c.hex() == pins["currency"] and cfg.hex() == pins[side+"_configuration"]
                and domain.hex() == (source_domain if i < 5 else pins["destination"]),
                "profile mismatch")
        if height == 1:
            require(previous.hex() == pins[side+"_genesis"], "wrong genesis")
        else:
            require(previous == ids[i-1] and old == rows[i-1][128:160], "broken chain")
        payload = (b"\x8d\x6eRLD-CHECKPOINT\x72RLD-PAYMENT-CTRL-5\x58\x20" + c
                   + b"\x75RLD-NATIVE-RELATION-1\x58\x20" + c + b"\x58\x20" + domain
                   + bytes([height]) + b"".join(b"\x58\x20"+d for d in
                                                (previous, old, new, batch, cfg, material)))
        require(len(payload) == 364 and digest(payload) == identifier, "wrong checkpoint")
        if i in (4, 5, 6):
            require(identifier.hex() == pins[("s5","d1","d2")[i-4]], "untrusted checkpoint")
        if i in (4, 6):
            require(new.hex() == signed[side+"_root"], "wrong signed tip")
        amounts = [int.from_bytes(row[j:j+16], "big") for j in range(292,372,16)]
        if i < 5:
            service = (0,5,10,11,11)[i]
            held, released = (87 if i == 3 else 0), (87 if i == 4 else 0)
            expected = [reward, reward-service-held-released, service, held, released]
        else:
            credit = 87 if i == 6 else 0
            expected = [0, credit, 0, 0, credit]
        require(amounts == expected, "wrong balance change")
        binding = bytes.fromhex(pins["controller"] + pins["ticket_digest"]) if i in (3,4,6) else zero*2
        require(row[372:] == cross[i] + binding, "different payment or reservation")


def statement(args, root):
    paths = [root / name for name in ("pins", "src", "dst")]
    for out, original, limit in zip(paths, (args.policy, args.source_inventory, args.destination_inventory),
                                     (16384, 20 << 20, 20 << 20), strict=True):
        out.write_bytes(read(original, limit))
    pins = budget.parse(paths[0].read_bytes())
    local = capsule.context(*paths)
    packet = read(args.packet, capsule.WIRE)
    parts = capsule.decode(local, packet)
    for name, raw in zip(capsule.FILES, parts, strict=True):
        (root / name).write_bytes(raw)
    trace = root / "trace"
    signed = budget.parse(run(args.exporter.resolve(strict=True), paths[0], *capsule.FILES, trace, root=root))
    require(capsule.context(*paths) == local, "changed local policy")
    money = joint.audit.statement(pins, local, parts, signed)
    raw = read(trace, OPENINGS + 7*ROW)
    votes = joint.claims(pins, parts[0], raw[:OPENINGS])
    body = money[len(joint.audit.TAG):] + b"".join(votes)
    require(len(body) == PRIOR, "unexpected previous statement")
    validate_rows(raw[OPENINGS:], pins, parts[0][3:35].hex(), signed)
    return TAG + body + raw[OPENINGS:], digest(packet), digest(raw), signed


def verify(args, root):
    expected, packet, trace, signed = statement(args, root)
    tools = args.tools.resolve(strict=True)
    compiler, checker = tools / "rld-ledger", tools / "rld-ledger-check"
    key, claim, proof, wrong = [root / n for n in ("key", "claim", "proof", "wrong")]
    claim.write_bytes(expected)
    if args.key:
        key.write_bytes(read(args.key, 1 << 20))
    else:
        run(compiler, "key", key, root=root)
    require(digest(read(key, 1 << 20)).hex() == VK, "unrecognized local verification key")
    if args.create_from:
        prior = root / "joint.proof"
        prior.write_bytes(read(args.create_from, 1 << 20))
        run(compiler, "prove", claim, prior, proof, root=root)
    else:
        proof.write_bytes(read(args.proof, 1 << 20))
    run(checker, key, claim, proof, root=root)
    seal = read(proof, 1 << 20)
    # Change each header, one old root, a slot, the mint, the release, D2
    # credit, the D1 cross reference, and the terminal ticket independently.
    offsets = [0, len(TAG)+96, len(TAG)+432+136]
    offsets.extend(len(TAG)+PRIOR+ROW*i+j for i, j in
                   ([(i,256) for i in range(7)] + [(2,96),(0,307),(4,371),(6,323),(5,372),(6,467)]))
    for i in offsets:
        wrong.write_bytes(expected[:i] + bytes([expected[i]^1]) + expected[i+1:])
        run(checker, key, wrong, proof, root=root, reject=True)
    for data in (seal+b"\x00", seal[:-1], seal[:-1]+bytes([seal[-1]^1])):
        wrong.write_bytes(data)
        run(checker, key, claim, wrong, root=root, reject=True)
    if args.create_from:
        with args.proof.open("xb") as out:
            out.write(seal)
    return dict(profile=TAG.decode(), verifier_key_sha256=VK, packet_sha256=packet.hex(),
                trace_sha256=trace.hex(), claim_sha256=digest(expected).hex(),
                proof_sha256=digest(seal).hex(), proof_bytes=len(seal),
                source_export=signed["source_export"], destination_tip=signed["destination_tip"],
                checked_headers=7, checked_vote_paths=8, negative_tests=len(offsets)+3,
                replayed_both_histories=True, succinct_ledger_execution=False,
                signatures_and_work_require_replay=True, ledger_authority=False,
                full_proof_cost_evaluated=False)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("tools","exporter","policy","source_inventory","destination_inventory","packet","proof"):
        ap.add_argument(name, type=Path)
    ap.add_argument("--key", type=Path, help="use a pinned local key instead of regenerating it")
    ap.add_argument("--create-from", type=Path, help="create new output using a joint proof")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(verify(ap.parse_args(), Path(tmp)), indent=2))
