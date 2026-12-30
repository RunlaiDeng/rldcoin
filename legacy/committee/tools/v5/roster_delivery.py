"""End-to-end offline delivery of the pinned research roster fixtures only.

No wallet secrets, production keys, issuance or ledger writes. The test
committee signs delivery metadata only. A receiver independently authenticates
the currency, configuration, raw witness, order statement and proof.
"""
import argparse
from pathlib import Path
from types import SimpleNamespace
import json
import os
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from dispatch import Dispatch
from auth import MLDSA65PrivateKey, Policy, Purpose
from courier import Route, Verified, digest, split
import order_policy


def require(condition, message):
    if not condition:
        raise ValueError(message)


def test(args, root):
    roster = json.loads((HERE / "evidence/v5-native-host.json").read_text())["public_test_inventories"]
    pin, = (x for x in roster if x["validators"] == args.validators)
    pins = [pin["test_" + field] for field in ("currency", "domain", "configuration")]
    n = args.validators * 131073
    instances = HERE / "evidence" / f"order-{n}"
    if args.fixture is None:
        fixture = root / "fixture"
        subprocess.run([args.host / "admission_stream", "fixture", str(args.validators), fixture],
                       check=True, timeout=1200)
    else:
        fixture = args.fixture
    raw = (fixture / "admission.cbor").read_bytes()
    require(len(raw) == pin["cbor_bytes"] and digest(raw).hex() == pin["cbor_sha256"], "fixture mismatch")
    positions = root / "permutation"
    subprocess.run([args.host / "positions", "pack", fixture / "admission.cbor",
                    *pins, positions, root / "ids"], check=True, stdout=subprocess.DEVNULL)
    length = (n * (n-1).bit_length() + 7) // 8
    require(positions.stat().st_size == length, "position length")
    seal = (instances / "proof").read_bytes()
    require(0 < len(seal) <= 1 << 20, "proof length")
    route = Route(bytes.fromhex(pins[0]), bytes.fromhex(pins[1]), digest(b"RLD-TEST-REMOTE"),
                  digest(b"ROSTER-ONLY" + bytes.fromhex(pins[2])))
    payload = raw + positions.read_bytes() + seal
    manifest, frames = split(route, payload)
    frames = list(frames)
    signers = [MLDSA65PrivateKey.generate() for _ in range(4)]
    committee = Policy(Purpose.COURIER_MANIFEST, 3, [k.public_key().public_bytes_raw() for k in signers])
    dispatch = Dispatch(route, committee, digest(b"RLD-TEST-GENESIS"), bytes.fromhex(pins[2]), 0, 1)
    certificate = dispatch.certificate(manifest, [dispatch.endorse(s, manifest) for s in signers[:3]])

    def reopen():
        return dispatch.open(root / "inbox.db", manifest, certificate)

    receiver = reopen()
    for i in range(1, len(frames), 2):
        require(receiver.receive(frames[i]), "lost new frame")
    receiver = reopen()
    gaps = receiver.missing(audit=True)
    require(gaps == tuple(range(0, len(frames), 2)), "resume index")
    require(not receiver.receive(frames[1]), "duplicate after restart")
    for i in reversed(gaps):
        require(receiver.receive(frames[i]), "resume failed")

    def verify(data):
        a, b = pin["cbor_bytes"], pin["cbor_bytes"] + length
        require(b < len(data) <= b + (1 << 20), "invalid total length")
        with tempfile.TemporaryDirectory() as tmp:
            witness, hints, proof = (Path(tmp) / name for name in ("cbor", "positions", "proof"))
            witness.write_bytes(data[:a])
            hints.write_bytes(data[a:b])
            proof.write_bytes(data[b:])
            options = SimpleNamespace(bin_dir=args.bin_dir, positions_tool=args.host / "positions",
                                      positions=hints, admission_stream=None, proof=proof, witness=witness,
                                      validators=args.validators, currency=pins[0], domain=pins[1],
                                      configuration=pins[2], out=None)
            result = order_policy.run(options)
            require(result["order_proof_verified"] and result["admission_host_verified"]
                    and result["roots_recomputed"] == 2 * args.validators
                    and result["ledger_authority"] is False
                    and all(result[k] == pin[k] for k in ("claim_sha256", "context", "vk_sha256",
                                                         "stream_sha256")), "unexpected local statement")
        return Verified(route, digest(data))

    require(receiver.consume(verify), "incomplete delivery")
    require(not reopen().consume(verify), "duplicate local acknowledgment")
    return dict(validators=args.validators, order_items=n, raw_bytes=len(raw), position_bytes=length,
                order_proof_bytes=len(seal), order_proof_sha256=digest(seal).hex(), frames=len(frames),
                payload_bytes=len(payload), certificate_bytes=len(certificate), manifest_bytes=len(manifest),
                bytes_without_retries=sum(map(len, frames)) + len(manifest) + len(certificate),
                resumed_frames=len(gaps), roots_checked=2 * args.validators, acknowledgments=1,
                full_admission_compressed=False, ledger_authority=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", type=Path, required=True)
    p.add_argument("--bin-dir", type=Path, required=True)
    p.add_argument("--validators", type=int, choices=(1, 4), required=True)
    p.add_argument("--fixture", type=Path)
    args = p.parse_args()
    args.host = args.host.resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(test(args, Path(folder)), indent=2))
