"""Offline controller audit across disconnected relay and receiver sessions.

All data and policy pins come from local public fixtures. No balance updates.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from courier import Inbox, Route, Verified, digest, split

AUDIT = "RLD-V5-ANCHORED-CONTROLLER-AUDIT-1"
ACTIONS = {"release": 1, "cancel": 2}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def trusted_route(policy, action):
    # Policy is a canonical CBOR array of six fixed-width IDs and a decision.
    require(len(policy) == 206 and policy[0] == 0x87 and policy[-1] == ACTIONS[action],
            "unexpected policy shape or decision")
    ids = []
    for pos in range(1, 205, 34):
        require(policy[pos:pos + 2] == b"\x58\x20", "invalid policy ID")
        ids.append(policy[pos + 2:pos + 34])
    currency, source, destination, configuration, checkpoint, controller = ids
    require(any(configuration) and any(checkpoint), "missing local history pin")
    return Route(currency, source, destination, controller)


def observation(currency, policy, terminal):
    # Independently reproduce codec::tagged over (profile, policy, terminal).
    def text(value):
        raw = value.encode("ascii")
        return (bytes([0x60 + len(raw)]) if len(raw) < 24 else bytes([0x78, len(raw)])) + raw

    return digest(b"\x86" + text("RLD-V5-CONTROLLER-OBSERVATION-1") + text("RLD-PAYMENT-CTRL-5")
                  + b"\x58\x20" + currency + text(AUDIT) + policy + b"\x58\x20" + terminal).hex()


def audit(binary, policy, action, packet):
    route = trusted_route(policy, action)
    with tempfile.TemporaryDirectory() as work:
        pins, data = Path(work) / "trusted.policy", Path(work) / "received.cbor"
        pins.write_bytes(policy)
        data.write_bytes(packet)
        result = subprocess.run([binary, "audit", pins, data], capture_output=True,
                                timeout=60, check=True, stdin=subprocess.DEVNULL)
    report = json.loads(result.stdout)
    require(report["ledger_authority"] is False and report["source_replayed"] is False,
            "unexpected authority")
    require(report["bytes"] == len(packet) and report["packet_sha256"] == digest(packet).hex(),
            "unexpected packet binding")
    require(type(report["decision"]) is int and report["decision"] == ACTIONS[action]
            and report["currency"] == route.currency.hex() and report["controller"] == route.ticket.hex()
            and report["source"] == route.source.hex() and report["destination"] == route.destination.hex(),
            "wrong local route, controller or outcome")
    obs = report["observation"]
    terminal = bytes.fromhex(obs["terminal"])
    require(obs["profile"] == AUDIT and len(terminal) == 32 and any(terminal)
            and obs["statement"] == observation(route.currency, policy, terminal),
            "observation not bound to local policy and terminal")
    return Verified(route, digest(packet)), obs["statement"]


def run_case(binary, root, name, other):
    # The receiver reads its local pins separately from its submission queue.
    fixture = root / "fixture"
    pins = (fixture / f"{name}.policy").read_bytes()
    route = trusted_route(pins, name)
    payload = (fixture / f"{name}.cbor").read_bytes()
    opposite = (fixture / f"{other}.cbor").read_bytes()
    manifest, packets = split(route, payload)
    pin = digest(manifest)
    relay_db, receiver_db = root / "relay.db", root / "recipient.db"
    relay = Inbox(relay_db, route, pin, manifest)
    for packet in packets:
        require(relay.receive(packet), "initial relay ingest failed")
    del relay, payload, packets

    # Next contact window. Only the persistent relay is available.
    relay = Inbox(relay_db, route, pin, manifest)
    inbox = Inbox(receiver_db, route, pin, manifest)
    count = len(inbox.missing())
    for index in reversed(inbox.missing()):
        frame = relay.forward(index)
        require(inbox.receive(frame) and not inbox.receive(frame), "unstable retransmission")
    del relay, inbox
    inbox = Inbox(receiver_db, route, pin, manifest)
    require(not inbox.consumed and not inbox.missing(), "a delivery is not a verified observation")
    statements = []

    def verify(data):
        verified, statement = audit(binary, pins, name, data)
        statements.append(statement)
        return verified

    def reject(trial, check):
        try:
            trial.consume(check)
        except subprocess.CalledProcessError as exc:
            require(exc.returncode == 1 and b"panicked" not in exc.stderr, "unexpected verifier failure")
        else:
            raise ValueError("invalid controller packet accepted")
        require(not trial.consumed and not statements, "invalid outcome acknowledged")

    # Change only the expected decision for this exact controller. A failed
    # local audit must leave the original bytes intact for a subsequent retry.
    other_pins = pins[:-1] + bytes([ACTIONS[other]])
    reject(inbox, lambda data: audit(binary, other_pins, other, data)[0])

    # Neither a packet for another outcome nor an altered packet becomes
    # acceptable when the carrier builds perfectly matching new frame hashes.
    altered = bytearray((fixture / f"{name}.cbor").read_bytes())
    altered[-1] ^= 1
    for index, invalid in enumerate((opposite, bytes(altered))):
        wrong, frames = split(route, invalid)
        trial = Inbox(root / f"substitution-{name}-{index}.db", route, digest(wrong), wrong)
        for frame in frames:
            trial.receive(frame)
        reject(trial, verify)

    require(inbox.consume(verify), "audit acknowledgment missing")
    restarted = Inbox(receiver_db, route, pin, manifest)
    require(not restarted.consume(verify) and len(statements) == 1, "duplicate observation")
    _, repeated = audit(binary, pins, name, (fixture / f"{name}.cbor").read_bytes())
    require(repeated == statements[0], "unstable observation ID")
    changed, _ = split(route, opposite)
    try:
        Inbox(receiver_db, route, digest(changed), changed)
    except ValueError:
        pass
    else:
        raise ValueError("another payload reopened the same controller")
    return dict(action=name, controller=route.ticket.hex(), frames=count, statement=repeated,
                local_acknowledgments=len(statements), substituted_packets_rejected=2,
                opposite_decision_rejected=True, source_replayed=False, ledger_authority=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("controller_audit", type=Path)
    binary = parser.parse_args().controller_audit.resolve(strict=True)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        subprocess.run([binary, "fixture", root / "fixture"], check=True, timeout=60)
        release = run_case(binary, root, "release", "cancel")
        cancel = run_case(binary, root, "cancel", "release")
        require(release["controller"] != cancel["controller"] and release["statement"] != cancel["statement"],
                "separate release and cancel fixtures required")
        print(json.dumps([release, cancel], indent=2))


if __name__ == "__main__":
    main()
