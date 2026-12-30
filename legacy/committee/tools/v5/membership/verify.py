"""Verify a single opening against a local V5 public inventory and trusted pins.

Only --proof comes from the prover. Never copy policy values, commitments or
tools from the peer. This is a read-only research check with no ledger effects.

Example using a separately provisioned local pins file (currency domain configuration):
python3 -I -B tools/v5/membership/verify.py --bin-dir "$tools" \
    --inventory-path "$host/inventory_path" --witness "$local_inventory" \
    --pins "$local_pins" --validator-index 0 --pool 0 --slot 23 \
    --commitment "$expected_commitment" --proof "$received_proof"
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check

MAX_PROOF = 1 << 20
MAX_INVENTORY = 20 << 20


def identifier(value):
    if len(value) != 64 or bytes.fromhex(value).hex() != value or not int(value, 16):
        raise ValueError("expected a nonzero lowercase 32-byte hex identifier")
    return value


def bounded(path, maximum):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= maximum:
        raise ValueError("invalid local file type or length")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    if not 0 < len(raw) <= maximum:
        raise ValueError("invalid file size")
    return raw


def descriptor(args):
    pins = [args.currency, args.domain, args.configuration]
    if args.pins is not None:
        if any(value is not None for value in pins):
            raise ValueError("choose one trusted descriptor source")
        pins = bounded(args.pins, 256).decode("ascii").split()
    if len(pins) != 3 or None in pins:
        raise ValueError("expected currency, domain and configuration pins")
    return [identifier(value) for value in pins]


def local_claim(path, pins, pool, slot, commitment):
    if (len(path) != 712 or path[:96] != b"".join(bytes.fromhex(v) for v in pins)
            or path[128:136] != pack(">II", pool, slot)
            or path[136:168] != bytes.fromhex(identifier(commitment))
            or not any(path[96:128]) or not any(path[168:200])):
        raise ValueError("local inventory does not match the requested opening")
    # Recompute the selected root from the trusted export before processing the seal.
    tag = (b"\x6eRLD-NATIVE-KEY", b"\x72RLD-CONTROLLER-KEY")[pool]
    proto = b"\x72RLD-PAYMENT-CTRL-5"
    field = b"\x58\x20"
    encoded = (bytes([slot]) if slot < 24 else bytes([24, slot]) if slot < 256
               else b"\x19" + pack(">H", slot))
    prefix = b"\x88" + tag + proto + b"".join(field + path[i:i+32] for i in (0, 32, 96))
    digest = sha256(prefix + b"\x00" + encoded + field + path[136:168]).digest()
    node = b"\x85\x6cRLD-KEY-NODE" + proto + field + path[:32]
    for level in range(16):
        sibling = path[200+32*level:232+32*level]
        left, right = (sibling, digest) if (slot >> level) & 1 else (digest, sibling)
        digest = sha256(node + field + left + field + right).digest()
    if digest != path[168:200]:
        raise ValueError("local path root mismatch")
    return check.claim(path)


def run(args):
    pins = descriptor(args)
    tools = args.bin_dir.resolve(strict=True)
    exporter = args.inventory_path.resolve(strict=True)
    if (args.validator_index not in range(4) or args.pool not in (0, 1)
            or args.slot not in range(65536)):
        raise ValueError("invalid validator, pool or slot")
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        witness, path, key, claim, proof = (root / name for name in
                                            ("inventory", "path", "vk", "claim", "proof"))
        proof.write_bytes(bounded(args.proof, MAX_PROOF))
        witness.write_bytes(bounded(args.witness, MAX_INVENTORY))
        subprocess.run([exporter, witness, *pins, str(args.validator_index), str(args.pool),
                        str(args.slot), path], check=True, timeout=120, stdout=subprocess.DEVNULL)
        raw = bounded(path, 712)
        public = local_claim(raw, pins, args.pool, args.slot, args.commitment)
        claim.write_bytes(public)
        path.unlink()
        witness.unlink()
        subprocess.run([tools / "rld-path", "key", key], check=True, timeout=1200,
                       stdout=subprocess.DEVNULL)
        vk_hash = sha256(bounded(key, MAX_PROOF)).hexdigest()
        if args.vk_sha256 is not None and vk_hash != identifier(args.vk_sha256):
            raise ValueError("unexpected locally compiled verification key")
        subprocess.run([tools / "rld-path-check", key, claim, proof], check=True,
                       timeout=60, stdout=subprocess.DEVNULL)
        return dict(profile=check.TAG.decode(), currency=pins[0], domain=pins[1], configuration=pins[2],
                    validator_index=args.validator_index, validator=raw[96:128].hex(), pool=args.pool,
                    slot=args.slot, commitment=args.commitment, root=raw[168:200].hex(),
                    vk_sha256=vk_hash, claim_sha256=sha256(public).hexdigest(),
                    proof_sha256=sha256(proof.read_bytes()).hexdigest(), membership_verified=True,
                    full_admission_proof=False, ledger_authority=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option in ("bin-dir", "inventory-path", "witness", "proof"):
        p.add_argument("--" + option, required=True, type=Path)
    p.add_argument("--pins", type=Path, help="trusted local file of three hex IDs")
    for option in ("currency", "domain", "configuration", "vk-sha256"):
        p.add_argument("--" + option, type=identifier)
    p.add_argument("--validator-index", type=int, choices=range(4), required=True)
    p.add_argument("--pool", type=int, choices=(0, 1), required=True)
    p.add_argument("--slot", type=int, required=True)
    p.add_argument("--commitment", type=identifier, required=True)
    os.umask(0o077)
    try:
        print(json.dumps(run(p.parse_args()), indent=2))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"membership verification failed: {exc}")
