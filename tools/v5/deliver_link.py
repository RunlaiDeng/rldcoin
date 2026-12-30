"""Public, deterministic LINK-1 payload in an offline ML-DSA courier exercise.

The expected root key and statement are already local. Only the proof crosses
the simulated link. The destination and task are transport policy, not a payee.
"""
import argparse
from dataclasses import replace
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from dispatch import Dispatch
from auth import MLDSA65PrivateKey, Policy, Purpose
from courier import Route, Verified, digest, split

SAMPLE = HERE / "evidence/link-524292"
KEY = "f9756d7320761dad612f5d2f58ddbf4daca34de128aae68e56466535338b9098"
CLAIM = "cfd8348c5555b6a32d76c08243f0f118b969b60d5dbdeb278098b3c231b5248a"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def rejected(fn):
    try:
        fn()
    except ValueError:
        return
    raise RuntimeError("unexpected transport acceptance")


def trial(checker, root):
    key, expected = (SAMPLE / name for name in ("vk", "claim"))
    public = expected.read_bytes()
    require(digest(key.read_bytes()).hex() == KEY and digest(public).hex() == CLAIM,
            "rebuild local keys and public inputs before testing")
    words = struct.unpack(">128Q", public[len(b"RLD-V5-LINK-1"):])
    def ident(i):
        return struct.pack(">8I", *words[i:i+8])
    destination = digest(b"RLD-V5-DISTANT-TEST-DOMAIN")
    task = digest(b"RLD-V5-LINK-DELIVERY-1" + destination + digest(public) + bytes.fromhex(KEY))
    route = Route(ident(37), ident(45), destination, task)
    keys = [MLDSA65PrivateKey.generate() for _ in range(4)]
    committee = Policy(Purpose.COURIER_MANIFEST, 3, [k.public_key().public_bytes_raw() for k in keys])
    dispatch = Dispatch(route, committee, digest(b"fixture-genesis"), ident(61), 0, 1)
    data = (SAMPLE / "proof").read_bytes()
    manifest, frames = split(route, data)
    frames = list(frames)
    votes = [dispatch.endorse(k, manifest) for k in keys[:3]]
    rejected(lambda: dispatch.certificate(manifest, votes[:2]))
    cert = dispatch.certificate(manifest, votes)
    db = root / "receive.db"
    for altered in (replace(dispatch, route=replace(route, destination=digest(b"other"))),
                    replace(dispatch, sequence=2), replace(dispatch, checkpoint=digest(b"stale"))):
        rejected(lambda: altered.open(db, manifest, cert))
    require(not db.exists(), "receiver allocated before verification")

    def check(blob):
        proof = root / "packet"
        proof.write_bytes(blob)
        p = subprocess.run([checker, key, expected, proof], capture_output=True, timeout=60)
        if p.returncode == 1 and b"panicked" not in p.stderr:
            raise ValueError("proof rejected")
        require(p.returncode == 0, "verifier failure")
        return Verified(route, digest(blob))

    hop = dispatch.open(root / "relay.db", manifest, cert)
    receiver = dispatch.open(db, manifest, cert)
    last = len(frames) - 1
    hop.receive(frames[last])
    require(receiver.receive(hop.forward(last)), "lost last frame")
    rejected(lambda: receiver.consume(check))
    # Restart both parties and request only the missing absolute frame numbers.
    hop = dispatch.open(root / "relay.db", manifest, cert)
    receiver = dispatch.open(db, manifest, cert)
    require(not receiver.receive(hop.forward(last)), "duplicate accepted")
    missing = receiver.missing()
    require(missing == tuple(range(last)), "unexpected recovery request")
    for i in reversed(missing):
        hop.receive(frames[i])
        receiver.receive(hop.forward(i))
    require(receiver.consume(check), "unverified receipt")
    require(not dispatch.open(db, manifest, cert).consume(check), "duplicate receipt")

    wrong, pieces = split(route, data[:-1] + bytes([data[-1] ^ 1]))
    signed = dispatch.certificate(wrong, [dispatch.endorse(k, wrong) for k in keys])
    altered = dispatch.open(root / "bad.db", wrong, signed)
    for piece in pieces:
        altered.receive(piece)
    rejected(lambda: altered.consume(check))
    require(not altered.consumed, "transport signatures replaced proof verification")
    return dict(synthetic_payment=True, local_key_and_claim_required=True, proof_bytes=len(data),
                frame_count=len(frames), manifest_bytes=len(manifest), certificate_bytes=len(cert),
                payload_with_frame_headers=sum(map(len, frames)),
                first_delivery_bytes_per_hop=len(manifest)+len(cert)+sum(map(len, frames)),
                repeated_frames_sent=1, missing_after_restart=list(missing), accepted_deliveries=1,
                invalid_proof_with_four_signatures_rejected=True, ledger_authority=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checker", type=Path)
    with tempfile.TemporaryDirectory() as t:
        print(json.dumps(trial(parser.parse_args().checker.resolve(strict=True), Path(t)), indent=2))
