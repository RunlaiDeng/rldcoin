"""Reconstruct and verify the economic roots proof from both signed histories.

Only the original packet and final proof come from the sender. The local
state_export binary must be built from the pinned reference implementation.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import layout
import audit_maps
from ledger_trace import verify_ledger as ledger

TAG = b"RLD-V5-ECONOMIC-ROOTS-1"
VK = "cc4903346f64d42220ff2cc3d771da2bc9870f10938d584bb328c03912248422"
require, read, digest, run = ledger.require, ledger.read, ledger.digest, ledger.run
capsule, budget = ledger.capsule, ledger.budget


def statement(args, root):
    paths = [root / name for name in ("pins","src","dst")]
    for target, source, size in zip(paths, (args.policy,args.source_inventory,args.destination_inventory),
                                    (16384,20<<20,20<<20),strict=True):
        target.write_bytes(read(source,size))
    pins = budget.parse(paths[0].read_bytes())
    local = capsule.context(*paths)
    packet = read(args.packet,capsule.WIRE)
    parts = capsule.decode(local,packet)
    for name, part in zip(capsule.FILES,parts,strict=True):
        (root/name).write_bytes(part)
    trace = root / "openings"
    signed = budget.parse(run(args.exporter.resolve(strict=True),paths[0],*capsule.FILES,trace,root=root))
    require(capsule.context(*paths) == local, "changed trust anchors")
    balance = ledger.joint.audit.statement(pins,local,parts,signed)
    data = read(trace,audit_maps.LIMIT)
    audit = audit_maps.audit(data,report=signed,require_empty_top=True)
    prefix = data[:audit_maps.PREFIX]
    votes = ledger.joint.claims(pins,parts[0],prefix[:ledger.OPENINGS])
    rows = prefix[ledger.OPENINGS:]
    ledger.validate_rows(rows,pins,parts[0][3:35].hex(),signed)
    body = balance[len(ledger.joint.audit.TAG):]+b"".join(votes)+rows
    program = layout.Layout()
    witness = program.witness(audit_maps.parse(data[audit_maps.PREFIX:]),body)
    return TAG+body,witness,signed,audit,digest(packet),digest(program.encode())


def verify(args, root):
    claim, witness, signed, audit, packet, program = statement(args,root)
    tools = args.tools.resolve(strict=True)
    compiler, checker = tools / "rld-economic", tools / "rld-economic-check"
    vk, expected, proof, wrong = [root/name for name in ("vk","statement","proof","wrong")]
    if args.key:
        vk.write_bytes(read(args.key,1<<20))
    else:
        run(compiler,"key",vk,root=root)
    require(digest(read(vk,1<<20)).hex() == VK, "unrecognized local economic circuit")
    expected.write_bytes(claim)
    if args.create_from:
        inputs, prior = root/"private",root/"prior"
        inputs.write_bytes(claim+witness)
        prior.write_bytes(read(args.create_from,1<<20))
        run(compiler,"prove",inputs,prior,proof,root=root)
    else:
        proof.write_bytes(read(args.proof,1<<20))
    run(checker,vk,expected,proof,root=root)
    raw = read(proof,1<<20)
    changes = [0,32,96,143,176,223,239,255,288,320,352,399,415,431,432+136]
    for i in range(7):
        changes.extend(ledger.PRIOR + i*ledger.ROW + j for j in (128,256,307,323,339))
    for i in changes:
        n = len(TAG)+i
        wrong.write_bytes(claim[:n]+bytes([claim[n]^1])+claim[n+1:])
        run(checker,vk,wrong,proof,root=root,reject=True)
    for corrupt in (raw[:-1],raw+b"\0",raw[:-1]+bytes([raw[-1]^1])):
        wrong.write_bytes(corrupt)
        run(checker,vk,expected,wrong,root=root,reject=True)
    if args.create_from:
        with args.proof.open("xb") as out:
            out.write(raw)
    return dict(profile=TAG.decode(),layout_sha256=program.hex(),verifier_key_sha256=VK,
                packet_sha256=packet.hex(),claim_sha256=digest(claim).hex(),proof_bytes=len(raw),
                proof_sha256=digest(raw).hex(),negative_checks=len(changes)+3,
                source_root=signed["source_root"],destination_root=signed["destination_root"],
                replayed_both_histories=True,authenticated_headers=7,authenticated_signer_paths=8,
                in_circuit_economic_checkpoints=["S5","D2"],in_circuit_tables=["outputs","services","counters"],
                checked_in_replay=audit["records"],empty_openings=audit["checked_empty_top"],
                amounts=signed["amounts"],signatures_and_work_require_replay=True,
                succinct_ledger_execution=False,ledger_authority=False,full_proof_cost_evaluated=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ("tools","exporter","policy","source_inventory","destination_inventory","packet","proof"):
        p.add_argument(name,type=Path)
    p.add_argument("--key",type=Path)
    p.add_argument("--create-from",type=Path,help="create a proof using an existing ledger trace proof")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(verify(p.parse_args(),Path(tmp)),indent=2))
