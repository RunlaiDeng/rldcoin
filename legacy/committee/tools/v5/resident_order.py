"""Receive an order proof when the exact public inventory is already local.

The receiver must provision its own descriptor and a committee authorized only
for delivery. Each check rereads and fully validates the local public data.
No cached verdict, supplied permutation or remotely supplied verifier key.
"""
import argparse
from dataclasses import dataclass, replace
from pathlib import Path
import json
import sys
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import order_policy
from dispatch import Dispatch
from courier import Route, Verified, digest, split
from auth import MLDSA65PrivateKey, Policy, Purpose

PROFILE = b"RLD-ORDER-WITH-LOCAL-INVENTORY-1"
LIMIT = 20 * 1024 * 1024


@dataclass(frozen=True)
class Receiver:
    dispatch: Dispatch
    validators: int
    inventory_hash: bytes
    local_file: Path
    tools: Path
    admission_stream: Path

    def verify(self, proof_bytes):
        if type(proof_bytes) is not bytes or not 0 < len(proof_bytes) <= 1 << 20:
            raise ValueError("order seal length")
        scope = self.dispatch
        route = scope.route
        if (type(self.validators) is not int or self.validators not in (1, 4)
                or type(self.inventory_hash) is not bytes or len(self.inventory_hash) != 32
                or route.ticket != digest(PROFILE + scope.checkpoint + self.inventory_hash)):
            raise ValueError("unrecognized inventory ticket")
        with self.local_file.open("rb") as handle:
            cbor = handle.read(LIMIT + 1)
        if not 0 < len(cbor) <= LIMIT or digest(cbor) != self.inventory_hash:
            raise ValueError("local inventory is missing, stale or corrupted")
        with tempfile.TemporaryDirectory() as tmp:
            witness, proof = Path(tmp) / "inventory", Path(tmp) / "proof"
            witness.write_bytes(cbor)
            proof.write_bytes(proof_bytes)
            result = order_policy.run(SimpleNamespace(
                bin_dir=self.tools, admission_stream=self.admission_stream,
                witness=witness, proof=proof, currency=route.currency.hex(), domain=route.source.hex(),
                configuration=scope.checkpoint.hex(), validators=self.validators, out=None))
            if (result["order_proof_verified"] is not True or result["ledger_authority"] is not False
                    or result["count"] != self.validators * 131073):
                raise ValueError("unexpected order result")
        return Verified(route, digest(proof_bytes))

    def open(self, db, manifest, certificate):
        return self.dispatch.open(db, manifest, certificate)


def exercise(args, work):
    # Only this test harness provisions public test pins and ephemeral relay keys.
    entries = json.loads((HERE / "evidence/v5-native-host.json").read_text())["public_test_inventories"]
    row, = (r for r in entries if r["validators"] == args.validators)
    currency, origin, config, expected = [bytes.fromhex(row[k]) for k in (
        "test_currency", "test_domain", "test_configuration", "cbor_sha256")]
    route = Route(currency, origin, digest(b"RLD-TEST-REMOTE"), digest(PROFILE + config + expected))
    signers = [MLDSA65PrivateKey.generate() for _ in range(4)]
    policy = Policy(Purpose.COURIER_MANIFEST, 3, [s.public_key().public_bytes_raw() for s in signers])
    dispatch = Dispatch(route, policy, digest(b"RLD-TEST-GENESIS"), config, 0, 1)
    receiver = Receiver(dispatch, args.validators, expected, args.inventory, args.bin_dir, args.admission_stream)
    seal = (HERE / "evidence" / f"order-{row['count']}" / "proof").read_bytes()
    manifest, chunks = split(route, seal)
    frames = list(chunks)
    certificate = dispatch.certificate(manifest, [dispatch.endorse(s, manifest) for s in signers[:3]])

    def inbox():
        return receiver.open(work / "inbox", manifest, certificate)

    first = inbox()
    first.receive(frames[-1])
    second = inbox()
    for i in reversed(second.missing(audit=True)):
        second.receive(frames[i])
    bad = work / "bad"
    bad.write_bytes(b"unexpected inventory")
    for path in [bad, work / "missing"]:
        try:
            second.consume(replace(receiver, local_file=path).verify)
        except (ValueError, FileNotFoundError):
            if second.consumed:
                raise RuntimeError("unverified inventory acknowledged")
        else:
            raise RuntimeError("stale or missing inventory accepted")
    if not inbox().consume(receiver.verify) or inbox().consume(receiver.verify):
        raise RuntimeError("resume or idempotence failure")
    return dict(validators=args.validators, local_cbor_bytes=args.inventory.stat().st_size,
                proof_bytes=len(seal), manifest_bytes=len(manifest), certificate_bytes=len(certificate),
                frames=len(frames), bytes_without_retries=len(manifest)+len(certificate)+sum(map(len, frames)),
                failed_local_checks=2, acknowledgments=1, ledger_authority=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Exercise a fixed public test inventory")
    p.add_argument("--inventory", type=Path, required=True)
    p.add_argument("--validators", choices=(1, 4), type=int, required=True)
    p.add_argument("--bin-dir", type=Path, required=True)
    p.add_argument("--admission-stream", type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(p.parse_args(), Path(tmp)), indent=2))
