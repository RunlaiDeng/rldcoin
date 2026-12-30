"""Prove or verify one recursive ordering/payment root against complete local V5 history.

The root verifies two subrelations. The receiver always checks raw inventory,
signed genesis, work, state transitions, QCs, links and final checkpoint locally.
No ledger entry, mint, transfer, snapshot override or fallback is provided.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from policy import digest, keys, require, statement, flow_policy, order_policy

MIB = 1 << 20


def copy_bounded(source, target, limit):
    require(stat.S_ISREG(source.lstat().st_mode), "regular input required")
    with source.open("rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "input size")
        data = f.read(limit + 1)
        require(len(data) == info.st_size, "unstable file")
    with target.open("xb") as f:
        f.write(data)
    return sha256(data).hexdigest()


def snapshot(root, inventory, cert, archive):
    # Copy once. All three local checks must see the same public bytes.
    copy_bounded(inventory, root / "inventory", 20*MIB)
    copy_bounded(cert, root / "certificate", 16*MIB)
    dst = root / "v5-segments"
    dst.mkdir(mode=0o700)
    if archive is None:
        return
    require(stat.S_ISDIR(archive.lstat().st_mode), "archive must be a directory")
    for index, path in enumerate(archive.iterdir()):
        require(index < 4095 and path.name == path.stem + ".cbor", "unexpected archive layout")
        expected = order_policy.checked(path.stem)
        require(copy_bounded(path, dst / path.name, MIB) == expected, "segment digest differs")


def run(args):
    n, m = args.validators * 131073, args.steps
    pins = [args.currency, args.domain, args.configuration, args.tip]
    tools = args.bin_dir.resolve(strict=True)
    host = args.host.resolve(strict=True)
    require(n in order_policy.KEYS and m in flow_policy.KEYS, "unreviewed shape")
    if args.action == "verify":
        require(args.proof is not None and not any((args.out, args.order_proof, args.flow_proof)),
                "verify requires only the parent proof")
    else:
        require(args.action == "prove" and args.out is not None and not args.proof and not args.out.exists(),
                "prove requires a new output path")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        snapshot(root, args.inventory, args.certificate, args.archive)
        trusted = root / "local"
        inv, cert, stream, trace = (root / x for x in ("inventory", "certificate", "stream", "trace"))
        order, flow, claim = (root / x for x in ("order.claim", "flow.claim", "claim"))
        if args.action == "verify":
            proof = root / "untrusted"
            copy_bounded(args.proof, proof, MIB)

        def execute(*cmd, timeout=900):
            subprocess.run(cmd, check=True, timeout=timeout, env=dict(os.environ, RLD_PUBLIC_INVENTORY=str(inv)),
                           stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)

        execute(host / "admission_stream", "export", inv, *pins[:3], stream)
        require(stream.stat().st_size == 32 * (n + 1), "validator count mismatch")
        execute(host / "flow_export", cert, *pins, str(m), trace, timeout=3600)
        rows = trace.read_bytes()
        require(rows.startswith(flow_policy.TAG) and len(rows) == len(flow_policy.TAG) + m*564,
                "payment trace")
        descriptor = bytes.fromhex("".join(pins[:3]))
        require(all(rows[i:i+96] == descriptor for i in range(len(flow_policy.TAG), len(rows), 564)),
                "foreign payment descriptor")
        require(rows[-564+160:-564+192] == bytes.fromhex(pins[3]), "foreign tip")
        execute(tools / "rld-inventory", "claim", stream, order)
        execute(tools / "rld-flow", "claim", trace, flow)
        claim.write_bytes(statement(order.read_bytes(), flow.read_bytes(), pins, n, m))

        if args.action == "prove":
            children = []
            for name, provided, source in [
                ("rld-inventory", args.order_proof, stream), ("rld-flow", args.flow_proof, trace)
            ]:
                child = root / (name + ".proof")
                if provided is None:
                    execute(tools / name, "prove", source, child, timeout=86400)
                else:
                    copy_bounded(provided, child, MIB)
                children.append(child)
            execute(tools / "rld-bridge", "prove", str(n), str(m), *children, trace, trusted)
            proof = trusted / "proof"
        else:
            execute(tools / "rld-bridge", "key", str(n), str(m), trusted)
        vk = keys(trusted, n, m)
        if args.root_key_sha256 is not None:
            require(vk == args.root_key_sha256, "unexpected bridge key")
        execute(tools / "rld-bridge-check", trusted / "vk", claim, proof)
        if args.action == "prove":
            copy_bounded(proof, args.out, MIB)
        return dict(profile="RLD-V5-BRIDGE-1", order_items=n, steps=m, checkpoint=pins[3],
                    root_key_sha256=vk, claim_sha256=digest(claim), proof_sha256=digest(proof),
                    proof_bytes=proof.stat().st_size, signed_history_replayed=True,
                    ledger_authority=False, full_history_compressed=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("action", choices=("prove", "verify"))
    for key in ("bin-dir", "host", "inventory", "certificate"):
        p.add_argument("--" + key, type=Path, required=True)
    for key in ("proof", "out", "order-proof", "flow-proof", "archive"):
        p.add_argument("--" + key, type=Path)
    for key in ("currency", "domain", "configuration", "tip"):
        p.add_argument("--" + key, type=order_policy.checked, required=True)
    p.add_argument("--validators", type=int, choices=(1, 4), required=True)
    p.add_argument("--steps", type=int, choices=flow_policy.KEYS, required=True)
    p.add_argument("--root-key-sha256", type=order_policy.checked)
    os.umask(0o077)
    print(json.dumps(run(p.parse_args()), indent=2))
