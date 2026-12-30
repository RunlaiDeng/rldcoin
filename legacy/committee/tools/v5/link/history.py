"""Read-only verification of a LINK-1 proof with a complete local signed history.

All pins, the slot and the expected commitment come from the receiver. A
verified slot does not attest that this key authorized a particular payment.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

V5 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(V5))
from link import policy
from membership import verify as opening
sys.path.insert(0, str(V5 / "combined"))
import combined_policy as combined
from bridge.history import copy_bounded, snapshot

require, digest = combined.require, combined.digest


def verify(args, root):
    pins = [args.currency, args.domain, args.configuration, args.tip]
    count, steps = args.validators * 131073, args.steps
    require(args.validator_index < args.validators and 0 <= args.slot < 65536, "key location")
    snapshot(root, args.inventory, args.certificate, args.archive)
    inventory, certificate, proof, ids, path, trace, order, flow, claim, keys = (
        root / name for name in ("inventory", "certificate", "proof", "ids", "path",
                                 "trace", "order", "flow", "claim", "keys"))
    copy_bounded(args.proof, proof, 1 << 20)
    host = args.host.resolve(strict=True)
    tools = args.bin_dir.resolve(strict=True)

    def run(*cmd):
        subprocess.run(cmd, check=True, timeout=3600, env=dict(os.environ, RLD_PUBLIC_INVENTORY=str(inventory)),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)

    # All local exports use the same private snapshot. Neither a signed courier
    # receipt nor an authenticated slot replaces the history verification.
    run(host / "admission_stream", "export", inventory, *pins[:3], ids)
    require(ids.stat().st_size == 32 * (count + 1), "roster size")
    run(host / "inventory_path", inventory, *pins[:3], str(args.validator_index),
        str(args.pool), str(args.slot), path)
    member = opening.local_claim(opening.bounded(path, 712), pins[:3], args.pool,
                                 args.slot, args.commitment)
    raw = ids.read_bytes()
    expected = bytes.fromhex(args.commitment)
    index, = (i for i in range(count) if raw[32*(i+1):32*(i+2)] == expected)
    run(host / "flow_export", certificate, *pins, str(steps), trace)
    rows = opening.bounded(trace, 10000)
    tag = combined.flow_policy.TAG
    require(rows.startswith(tag) and len(rows) == len(tag) + steps*564, "history trace layout")
    context = bytes.fromhex("".join(pins[:3]))
    require(all(rows[i:i+96] == context for i in range(len(tag), len(rows), 564)), "payment descriptor")
    require(rows[-564+160:-564+192] == bytes.fromhex(args.tip), "tip")
    run(tools / "rld-inventory", "claim", ids, order)
    run(tools / "rld-flow", "claim", trace, flow)
    parent = combined.statement(order.read_bytes(), flow.read_bytes(), pins, count, steps)
    claim.write_bytes(policy.statement(parent, member, index))

    run(tools / "rld-link", "key", str(count), str(steps), keys)
    require(digest(keys / "vk") == args.root_key_sha256, "unexpected local verifier")
    run(tools / "rld-link-check", keys / "vk", claim, proof)
    return dict(profile=policy.TAG.decode(), validators=args.validators, tip=args.tip, row=index,
                validator_index=args.validator_index, pool=args.pool, slot=args.slot,
                commitment=args.commitment, root_key_sha256=args.root_key_sha256,
                claim_sha256=digest(claim), proof_sha256=digest(proof), signed_history_replayed=True,
                full_history_compressed=False, payment_signer_proven=False, ledger_authority=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("bin-dir", "host", "inventory", "certificate", "proof"):
        p.add_argument("--" + key, type=Path, required=True)
    p.add_argument("--archive", type=Path)
    for key in ("currency", "domain", "configuration", "tip", "commitment", "root-key-sha256"):
        p.add_argument("--" + key, type=opening.identifier, required=True)
    p.add_argument("--validators", type=int, choices=(1, 4), required=True)
    p.add_argument("--validator-index", type=int, choices=range(4), required=True)
    p.add_argument("--pool", type=int, choices=(0, 1), required=True)
    p.add_argument("--slot", type=int, required=True)
    p.add_argument("--steps", type=int, choices=combined.flow_policy.KEYS, required=True)
    os.umask(0o077)
    args = p.parse_args()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            print(json.dumps(verify(args, Path(tmp))))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"LINK-1 verification failed: {exc}")
