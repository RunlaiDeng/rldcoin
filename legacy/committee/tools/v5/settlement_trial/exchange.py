"""Four separate research processes. No shared chain state or imported balances.

All key material is public test data except disposable courier keys. These
are isolated executions of the ledger rules, not production wallet actions.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from budget import nonce_text
from delivery import (Dispatch, MLDSA65PrivateKey, Policy, Purpose, Route, Verified,
                      digest, identifier, read, rejected, require, split)


def stage(executable, name, nonce, home, *inputs, invalid=False):
    # Receipt callbacks have no ledger effect. The only persistent effect is
    # the proof of delivery. Repeating a check creates no spendable output.
    with tempfile.TemporaryDirectory(dir=home) as work:
        base = Path(work)
        files = []
        for i, payload in enumerate(inputs):
            path = base / f"in-{i}"
            path.write_bytes(payload)
            files.append(path)
        out = base / "signed"
        proc = subprocess.run([executable, "legs", name, nonce, out, *files], cwd=base,
                              env={"RLD_PUBLIC_INVENTORY": str(base / "src"),
                                   "RLD_DESTINATION_INVENTORY": str(base / "dst")},
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=1800)
        if invalid:
            require(proc.returncode == 1 and b"panicked" not in proc.stderr
                    and not out.exists(), "unexpected result on invalid delivery")
            return
        require(proc.returncode == 0, f"{name}: {proc.stderr[-400:]!r}")
        return read(out, 16 << 20)


def handoff(home, route, previous, genesis, number, data, validate, *, channel=None):
    def receive(raw):
        if channel is None:
            return raw
        received=channel.transfer(raw)
        require(type(received) is bytes and raw==received, "unexpected TLS payload")
        return received

    keys = [MLDSA65PrivateKey.generate() for _ in range(4)]
    committee = Policy(Purpose.COURIER_MANIFEST, 3, [k.public_key().public_bytes_raw() for k in keys])
    dispatch = Dispatch(route, committee, genesis, previous, 0, number)
    header, chunks = split(route, data)
    chunks = list(chunks)
    votes = [dispatch.endorse(k, header) for k in keys[:3]]
    rejected(lambda: dispatch.certificate(header, votes[:2]))
    cert = dispatch.certificate(header, votes)
    db = home / f"flight-{number}.db"
    inbox = dispatch.open(db, receive(header), receive(cert))
    # Cut the link before a complete message can reach the application.
    for i in range(len(chunks)-1, 0, -2):
        require(inbox.receive(receive(chunks[i])), "failed to store a new frame")
    rejected(lambda: inbox.consume(lambda _: (_ for _ in ()).throw(RuntimeError("incomplete"))))
    del inbox
    inbox = dispatch.open(db, receive(header), receive(cert))
    missing = inbox.missing(audit=True)
    require(len(missing) > 0, "expected an incomplete transmission")
    for i in reversed(missing):
        require(inbox.receive(receive(chunks[i])), "failed to restore frame")
    require(not inbox.receive(receive(chunks[0])), "duplicate frame accepted")
    verified = []

    def process(packet):
        result = validate(packet)
        require(type(result) is bytes and 0 < len(result) <= 16 << 20, "missing signed result")
        verified.append((packet, result))
        return Verified(route, digest(packet))

    require(inbox.consume(process), "missing verified handoff")
    reopened = dispatch.open(db, receive(header), receive(cert))
    require(not reopened.consume(process) and len(verified) == 1, "duplicate callback")
    accepted, result = verified[0]
    return accepted, result, dict(payload_bytes=len(data), payload_sha256=digest(data).hex(),
                                   first_delivery_bytes=len(header)+len(cert)+sum(map(len, chunks)),
                                   frames=len(chunks), recovered=len(missing), accepted=1)


def exercise(tools, nonce, prior, root, *, protected_link=False):
    exe = (tools / "settlement_trial").resolve(strict=True)
    source, target = root / "source", root / "destination"
    source.mkdir()
    target.mkdir()
    # Only transport pins, never a precomputed checkpoint or a funded State.
    data = json.loads(read(prior / "policy.json", 16384))
    currency = read(prior / "currency.cbor", 65536)
    cid = identifier(data["currency"])
    require(currency[:3] == b"\x8e\x58\x20" and
            digest(b"\x83\x6cRLD-CURRENCY\x72RLD-PAYMENT-CTRL-5" + currency) == cid,
            "local currency mismatch")
    src, dst = currency[3:35], identifier(data["destination"])
    sg, dg = (identifier(data[k]) for k in ("source_genesis", "destination_genesis"))

    def route(name, sending, receiving):
        task = digest(b"RLD-TEST-EXCHANGE-1" + name + identifier(data["controller"]))
        return Route(cid, sending, receiving, task)

    sessions=[]
    def flight(*args):
        if not protected_link:
            return handoff(*args)
        # Distinct temporary, mutually authenticated identities per flight.
        # The pinned ML-DSA dispatch quorum remains mandatory in either case.
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "continuity"))
        from secure_link import SecureLink
        with SecureLink() as channel:
            result = handoff(*args, channel=channel)
            sessions.append(channel.report())
        return result

    sent_s3 = stage(exe, "s3", nonce, source)
    s3, sent_d1, first = flight(target, route(b"S3", src, dst), sg, sg, 3, sent_s3,
                                lambda raw: stage(exe, "d1", nonce, target, raw))
    d1, sent_s5, second = flight(source, route(b"D1", dst, src), digest(sent_s3), dg, 1, sent_d1,
                                 lambda raw: stage(exe, "s5", nonce, source, sent_s3, raw))
    # The destination must refuse an earlier, properly signed source tip.
    stage(exe, "d2", nonce, target, sent_d1, s3, invalid=True)
    s5, d2, third = flight(target, route(b"S5", src, dst), digest(sent_d1), sg, 5, sent_s5,
                            lambda raw: stage(exe, "d2", nonce, target, sent_d1, raw))
    # Compare with a standalone execution only after both fresh histories exist.
    require(s5 == read(prior / "s5.cbor", 16 << 20) and d2 == read(prior / "d2.cbor", 16 << 20),
            "independent checkpoints differ from the paired execution")
    report = dict(profile="RLD-V5-TEST-EXCHANGE-1", source_and_destination_isolated=True,
                synthetic_test_keys=True, shared_state=False, signed_funding=first,
                signed_reservation=second, signed_export=third, old_source_rejected=True,
                import_bytes=len(d2), import_sha256=digest(d2).hex(),
                verified_import_matches=True, ledger_authority=False, succinct=False)
    if protected_link:
        require(len(sessions)==3, "missing TLS flight")
        report["transport_security"]=sessions
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("tools", type=Path)
    parser.add_argument("nonce", type=nonce_text)
    parser.add_argument("reference_history", type=Path)
    parser.add_argument("--protected-link",action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(args.tools, args.nonce, args.reference_history, Path(tmp), protected_link=args.protected_link), indent=2))
