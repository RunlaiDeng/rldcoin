"""Offline delivery of one public S5 export to an independent D2 auditor.

Run with a trusted verify_pair executable and a public settlement fixture.
Only S5 travels. The receiver provisions its policy, currency, D2 and both
inventories locally. Test courier keys have no role in settlement. One local
acknowledgment applies only to this run's persistent inbox, never a ledger.
"""
import argparse
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dispatch import Dispatch
from auth import MLDSA65PrivateKey, Policy, Purpose
from courier import Route, Verified, digest, split

MIB = 1 << 20
BACKEND = "rld-v5-ml-dsa-65-import-replay-1"
SINGLE_COPY = "rld-v5-ml-dsa-65-single-copy-1"
REWARD = 10**24


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def identifier(value):
    raw = bytes.fromhex(value)
    require(len(raw) == 32 and any(raw) and raw.hex() == value, "invalid local identifier")
    return raw


def read(path, maximum):
    require(not path.is_symlink() and path.is_file(), "expected regular file")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(0 < len(raw) <= maximum, "fixture size")
    return raw


def provision(fixture, local):
    # Snapshot the receiver inputs before touching any sender data.
    local.mkdir()
    for name, limit in (("src", 20*MIB), ("dst", 20*MIB), ("policy.json", 16384),
                        ("currency.cbor", 65536), ("d2.cbor", 16*MIB)):
        directory = fixture if name in ("src", "dst") else fixture / "result"
        (local / name).write_bytes(read(directory / name, limit))
    pins = json.loads((local / "policy.json").read_bytes())
    currency = (local / "currency.cbor").read_bytes()
    # Currency is a canonical array of 14 fields, starting with bootstrap.
    # The Rust verifier decodes the entire local object under its own limits.
    require(currency.startswith(b"\x8e\x58\x20") and len(currency) >= 35, "currency encoding")
    cid = digest(b"\x83\x6cRLD-CURRENCY\x72RLD-PAYMENT-CTRL-5" + currency)
    require(cid == identifier(pins["currency"]), "wrong local currency")
    route = Route(cid, currency[3:35], identifier(pins["destination"]), identifier(pins["controller"]))
    require(pins["recipient_atoms"] == "86" and pins["destination_fee_atoms"] == "1",
            "wrong settlement trial amounts")
    return pins, route


def check_report(report, pins, *, single_copy=False):
    require(type(single_copy) is bool, "expected locally selected research profile")
    backend = SINGLE_COPY if single_copy else BACKEND
    require(report["backend"] == backend and report["both_histories_replayed"] is True
            and report["ledger_authority"] is False and report["succinct"] is False,
            "expected full, read-only replay of both histories")
    for result, expected in (("currency", "currency"), ("controller", "controller"),
                             ("source_export", "s5"), ("reservation", "d1"), ("destination_tip", "d2")):
        require(identifier(report[result]) == identifier(pins[expected]), "wrong settlement history")
    # verify_pair checks the exact owners, covers, operation-derived output
    # IDs, amounts and destination output count against the replayed state.
    money = report["amounts"]
    require(identifier(money["recipient_output"]) != identifier(money["destination_fee_output"]),
            "aliasing recipient and fee outputs")
    expected = dict(issued_atoms=str(REWARD), destination_issued_atoms="0",
                    recipient_atoms=pins["recipient_atoms"], destination_fee_atoms=pins["destination_fee_atoms"],
                    destination_credit_atoms="87", source_service_atoms="11",
                    source_unspent_atoms=str(REWARD - 98))
    require(all(money[name] == value for name, value in expected.items()), "settlement amount mismatch")
    return money


def alter_terminal(payload, route, pins):
    # Negative fixture only. Change one signed release ticket digest without
    # damaging CBOR framing, then let a fresh transport quorum endorse it.
    marker = b"\x87\x58\x20" + route.currency + b"\x58\x20" + route.ticket
    start = payload.index(marker) + len(marker)
    pos = start + 2*34  # initial controller and S4 checkpoint
    ticket = identifier(pins["ticket_digest"])
    require(payload.startswith(b"\x01\x58\x20" + ticket, pos), "missing signed release terminal")
    at = pos + 3
    return payload[:at] + bytes([payload[at] ^ 1]) + payload[at+1:]


def rejected(action):
    try:
        action()
    except ValueError:
        return
    raise RuntimeError("transport accepted an invalid request")


def deliver(checker, fixture, root, *, single_copy=False):
    local = root / "receiver"
    pins, route = provision(fixture, local)
    keys = [MLDSA65PrivateKey.generate() for _ in range(4)]
    committee = Policy(Purpose.COURIER_MANIFEST, 3, [k.public_key().public_bytes_raw() for k in keys])
    dispatch = Dispatch(route, committee, identifier(pins["source_genesis"]), identifier(pins["s5"]), 0, 5)

    def send(sender, blob):
        manifest, frames = split(sender.route, blob)
        votes = [sender.endorse(k, manifest) for k in keys[:3]]
        return manifest, sender.certificate(manifest, votes), list(frames)

    payload = read(fixture / "result/s5.cbor", 16*MIB)
    manifest, certificate, frames = send(dispatch, payload)
    require(len(frames) >= 2, "expected a multi-frame S5")
    db = root / "receiver.db"
    altered_route = replace(route, ticket=digest(b"unrelated ticket" + route.ticket))
    wrong, wrong_cert, _ = send(replace(dispatch, route=altered_route), payload)
    rejected(lambda: dispatch.open(db, wrong, wrong_cert))
    bad_cert = certificate[:-1] + bytes([certificate[-1] ^ 1])
    rejected(lambda: dispatch.open(db, manifest, bad_cert))
    require(not db.exists(), "allocated an unauthenticated inbox")

    attempts = []
    accepted = []

    def verify(data):
        # Launch a fresh process with only receiver-selected inputs. A valid
        # delivery and the signed negative control each get exactly one call.
        attempts.append(digest(data))
        require(len(attempts) <= 2, "unexpected verifier retry")
        with tempfile.TemporaryDirectory(dir=local) as tmp:
            packet = Path(tmp) / "received.cbor"
            packet.write_bytes(data)
            proc = subprocess.run(
                [checker, local / "policy.json", local / "currency.cbor", packet, local / "d2.cbor"],
                env={"RLD_PUBLIC_INVENTORY": str(local / "src"),
                     "RLD_DESTINATION_INVENTORY": str(local / "dst")},
                stdin=subprocess.DEVNULL, capture_output=True, timeout=1800,
            )
        proc.check_returncode()
        money = check_report(json.loads(proc.stdout), pins, single_copy=single_copy)
        accepted.append(money)
        return Verified(route, digest(data))

    # A relay with only one frame can forward it before disconnection.
    relay_db = root / "relay.db"
    relay = dispatch.open(relay_db, manifest, certificate)
    inbox = dispatch.open(db, manifest, certificate)
    last = len(frames) - 1
    require(relay.receive(frames[last]) and inbox.receive(relay.forward(last)), "first hop")
    rejected(lambda: inbox.consume(verify))
    require(not attempts and not inbox.consumed, "partial delivery reached verifier")
    del inbox, relay

    relay = dispatch.open(relay_db, manifest, certificate)
    inbox = dispatch.open(db, manifest, certificate)
    require(not inbox.receive(relay.forward(last)), "duplicate stored after restart")
    missing = inbox.missing(audit=True)
    require(missing == tuple(range(last)), "incorrect resume request")
    rejected(lambda: inbox.receive(frames[0][:-1] + bytes([frames[0][-1] ^ 1])))
    for i in reversed(missing):
        require(relay.receive(frames[i]) and inbox.receive(relay.forward(i)), "out-of-order relay")
    require(not inbox.missing(audit=True) and not inbox.consumed, "invalid pre-verification state")

    # Isolate the negative control from the genuine ticket's durable spool.
    tampered = alter_terminal(payload, route, pins)
    changed, signed, pieces = send(dispatch, tampered)
    trial = dispatch.open(root / "negative.db", changed, signed)
    for piece in pieces:
        require(trial.receive(piece), "negative control transport")
    try:
        trial.consume(verify)
    except subprocess.CalledProcessError as error:
        require(error.returncode == 1 and b"checkpoint continuity" in error.stderr
                and b"panicked" not in error.stderr, "unexpected verifier failure")
    else:
        raise RuntimeError("accepted a changed signed terminal")
    require(not trial.consumed and not accepted and attempts == [digest(tampered)],
            "invalid ticket acknowledged")

    require(inbox.consume(verify), "valid S5 unacknowledged")
    restarted = dispatch.open(db, manifest, certificate)
    require(restarted.consumed and not restarted.receive(frames[0]) and not restarted.consume(verify),
            "duplicate acknowledgment")
    rejected(lambda: dispatch.open(db, changed, signed))
    require(len(accepted) == 1 and attempts == [digest(tampered), digest(payload)],
            "incorrect cold verification count")
    framed = sum(map(len, frames))
    first = len(manifest) + len(certificate) + framed
    return dict(backend=SINGLE_COPY if single_copy else BACKEND, controller=pins["controller"], ticket_digest=pins["ticket_digest"],
                source_export=pins["s5"], destination_tip=pins["d2"], amounts=accepted[0],
                payload="s5.cbor", payload_sha256=digest(payload).hex(), payload_bytes=len(payload),
                frame_count=len(frames), frame_headers_bytes=framed-len(payload),
                manifest_bytes=len(manifest), certificate_bytes=len(certificate),
                first_delivery_bytes_per_hop=first, resumed_missing_frames=len(missing),
                duplicate_frame_bytes=len(frames[last]), cold_verifier_calls=len(attempts),
                wrong_ticket_rejected=True, signed_terminal_tampering_rejected=True,
                local_acknowledgments=len(accepted), both_histories_replayed=True,
                ledger_authority=False, new_credit=False, succinct=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("verify_pair", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(deliver(args.verify_pair.resolve(strict=True),
                                 args.fixture.resolve(strict=True), Path(folder)), indent=2))
