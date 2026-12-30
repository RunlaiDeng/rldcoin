"""Run a trusted local verify_pair on both signed histories after a courier handoff."""
import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "settlement_trial"))
from receiver import Dispatch, Receiver, auth, digest, require
from courier import Verified, split
import capsule
import delivery


def members():
    keys = [auth.MLDSA65PrivateKey.generate() for _ in range(4)]
    return keys, auth.Policy(auth.Purpose.COURIER_MANIFEST, 3,
                             [key.public_key().public_bytes_raw() for key in keys])


def endorse(dispatch, manifest, keys):
    return dispatch.certificate(manifest, [dispatch.endorse(k, manifest) for k in keys[:3]])


def transition(state, policy, old, new):
    votes = [state.endorse(policy, k, incoming=False) for k in old[:3]]
    countersigned = [state.endorse(policy, k, incoming=True) for k in new[1:]]
    return state.certificate(policy, votes, countersigned)


def run(checker, fixture, temp, *, single_copy=False, channel=None):
    def receive(raw):
        # Only the caller can choose the transport. A channel error aborts
        # the entire exchange, including retries after a simulated restart.
        if channel is None:
            return raw
        value = channel.transfer(raw)
        require(type(value) is bytes and value == raw, "incorrect protected transmission")
        return value
    backend = delivery.SINGLE_COPY if single_copy else delivery.BACKEND
    # Local public research inputs, never supplied through the courier.
    local = temp / "trusted"
    pins, route = delivery.provision(fixture, local)
    inputs = local / "policy.json", local / "src", local / "dst"
    context = capsule.context(*inputs)
    source = capsule.bounded(fixture / "result/s5.cbor", capsule.LIMITS[1])
    currency = capsule.bounded(local / "currency.cbor", capsule.LIMITS[0])
    destination = capsule.bounded(local / "d2.cbor", capsule.LIMITS[2])
    verifier_hash = digest(capsule.bounded(checker, 64 << 20))

    def application():
        return digest(backend.encode() + verifier_hash + b"".join(capsule.context(*inputs))
                      + digest(currency) + digest(destination))

    keys, committee = members()
    replacement, successor = members()
    trusted = Dispatch(route, committee, delivery.identifier(pins["source_genesis"]),
                       delivery.identifier(pins["s5"]), 0, 5)
    database = temp / "receipts.sqlite"

    def restart(**options):
        return Receiver(database, trusted, application(), **options)

    packet = capsule.encode(context, (currency, source, destination))
    manifest, chunks = split(route, packet)
    frames = list(chunks)
    require(len(frames) > 1, "expected a partial delivery")
    old = endorse(trusted, manifest, keys)
    receiver = restart(create=True)
    require(receiver.admit(receive(manifest), receive(old)) and receiver.inbox.receive(receive(frames[-1])), "first contact")
    initial = receiver.checkpoint
    vote = transition(receiver.state, successor, keys, replacement)
    del receiver

    # No clock or expiry assumption between contacts. Only the last frame
    # survived. The handoff signs its exact manifest and the previous head.
    receiver = restart(checkpoint=initial)
    receiver.rotate(receive(vote))
    rotated = receiver.checkpoint
    del receiver
    receiver = restart(checkpoint=rotated)
    delivery.rejected(lambda: receiver.admit(receive(manifest), receive(old)))
    delivery.rejected(lambda: receiver.rotate(receive(vote)))
    active = replace(trusted, epoch=1, committee=successor)
    require(receiver.state.dispatch == active and not receiver.admit(
        receive(manifest), receive(endorse(active, manifest, replacement))), "new committee activation")
    missing = receiver.inbox.missing(audit=True)
    require(missing == tuple(range(len(frames) - 1)), "unexpected restart request")
    for i in reversed(missing):
        require(receiver.inbox.receive(receive(frames[i])) and not receiver.inbox.receive(receive(frames[i])),
                "incorrect frame deduplication")
    attempts, accepted = [], []

    def verify(data):
        received_currency, _, received_d2 = capsule.decode(context, data)
        require(received_currency == currency and received_d2 == destination, "wrong local history")
        require(digest(capsule.bounded(checker, 64 << 20)) == verifier_hash, "verifier changed")
        attempts.append(digest(data))
        report = capsule.replay(checker, *inputs, data, single_copy=single_copy)["settlement"]
        amounts = delivery.check_report(report, pins, single_copy=single_copy)
        accepted.append(amounts)
        return Verified(route, digest(data))

    # Even an independently signed transport carrying a changed S5 release
    # must fail in the Rust verifier. A different spool isolates the control.
    changed = delivery.alter_terminal(source, route, pins)
    bad = capsule.encode(context, (currency, changed, destination))
    wrong, pieces = split(route, bad)
    negative = Receiver(temp / "control.sqlite", trusted, application(), create=True)
    negative.admit(receive(wrong), receive(endorse(trusted, wrong, keys)))
    for piece in pieces:
        negative.inbox.receive(receive(piece))
    try:
        negative.inbox.consume(verify)
    except ValueError as error:
        require(str(error) == "independent settlement check rejected", "unrelated replay failure")
    else:
        raise ValueError("accepted altered S5 terminal")
    require(not negative.inbox.consumed and not accepted, "acknowledged invalid settlement")
    receiver = restart(checkpoint=rotated)
    require(receiver.inbox.consume(verify), "missing acknowledgment")
    sealed = receiver.checkpoint
    del receiver
    receiver = restart(checkpoint=sealed)
    require(receiver.inbox.consumed and not receiver.inbox.receive(receive(frames[-1]))
            and not receiver.inbox.consume(verify) and len(accepted) == 1
            and attempts == [digest(bad), digest(packet)], "repeated acknowledgment")
    return dict(backend=backend, auth_version=auth.VERSION, suite=auth.SUITE,
                committee="ML-DSA-65", outgoing_quorum=3, incoming_quorum=3,
                committee_size=4, epoch=receiver.state.dispatch.epoch, old_certificate_rejected=True,
                frame_count=len(frames), requested_after_restart=len(missing),
                source_export=pins["s5"], reservation=pins["d1"], destination_tip=pins["d2"],
                packet_sha256=digest(packet).hex(), verifier_sha256=verifier_hash.hex(),
                verifier_attempts=len(attempts), altered_signed_release_rejected=True,
                both_histories_replayed=True, amounts=accepted[0], local_acknowledgments=1,
                new_credit=False, ledger_authority=False, succinct=False)


def secured(checker,fixture,temp,*,single_copy=False):
    from secure_link import SecureLink
    with SecureLink() as channel:
        report=run(checker,fixture,temp,single_copy=single_copy,channel=channel)
        report["transport_security"]=channel.report()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("verify_pair", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--protected-link",action="store_true",help="require mutual hybrid TLS on every transfer")
    args = parser.parse_args()
    trial = secured if args.protected_link else run
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="rld-continuity-") as work:
        print(json.dumps(trial(args.verify_pair.resolve(strict=True), args.fixture.resolve(strict=True),
                             Path(work)), indent=2))
