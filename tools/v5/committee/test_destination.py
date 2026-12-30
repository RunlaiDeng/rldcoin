"""Reproduce the public 1+4 trial using a trusted local reference/candidate kit.

The fixed S1 input is verified under the existing work rules. No nonce selection,
external data, wallets or ledger writes. JSON goes to stdout only after all checks.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "settlement_trial"))
import audit_budget
import budget
import capsule
import delivery
import exchange

NONCE = "113851"
require = budget.require
# Bind the reference and optimized executables to the same published test
# currency, source inventory, four-validator destination and signed ticket.
EXPECTED = {
    "src": audit_budget.FIXED[audit_budget.SOURCE][1],
    "dst": "d2926629655dbbdca9f09b4acb552a537f81fa999e42a743ce26fca0949b6336",
    "currency.cbor": audit_budget.FIXED["currency.cbor"][1],
    "policy.json": "1ef3b4809108d841b078a42fb7ab19ed67c2f2a7193e4c4aa3f67f9d3c93bce6",
    "s5.cbor": "066e180426965454e81e33b07e840045511653b3652e2a91a56eeabd68c92572",
    "d2.cbor": "3b031ce5aff625b3c64009bd5d91d5e7c1d2975ab71283686675c6c35fc196f0",
}


def generate(tools, root):
    root.mkdir()
    history, src, dst = root / "result", root / "src", root / "dst"
    proc = subprocess.run([tools / "settlement_trial", "replay", NONCE, history],
                          env={"RLD_PUBLIC_INVENTORY": str(src), "RLD_DESTINATION_INVENTORY": str(dst)},
                          cwd=root, capture_output=True, stdin=subprocess.DEVNULL, timeout=1800)
    require(proc.returncode == 0, f"{tools.name} replay failed: {proc.stderr[-400:]!r}")
    data = {k: capsule.bounded(history / k, budget.LIMITS[k]) for k in budget.HISTORY}
    data.update(src=capsule.bounded(src, 20 << 20), dst=capsule.bounded(dst, 20 << 20))
    for name, expected in EXPECTED.items():
        require(capsule.digest(data[name]).hex() == expected, f"wrong 1+4 fixture: {name}")
    return data, proc.stdout


def run(tools, root):
    ref, opt = tools / "reference", tools / "candidate"
    a, b = root / "reference", root / "candidate"
    data, generated = generate(ref, a)
    candidate, other = generate(opt, b)
    require(data == candidate and generated == other, "different generated histories")
    policy = budget.parse(data["policy.json"])
    inputs = a / "result/policy.json", a / "src", a / "dst"
    pins = capsule.context(*inputs)
    parts = tuple(data[name] for name in capsule.FILES)
    packet = capsule.encode(pins, parts)
    require(capsule.decode(pins, packet) == parts, "lossy transcript")
    # Both independent cold verifiers replay the same compressed export.
    report = capsule.replay(ref / "verify_pair", *inputs, packet)
    require(report == capsule.replay(opt / "verify_pair", b / "result/policy.json", b / "src",
                                     b / "dst", packet), "verifier disagreement")
    checked = budget.check_result(data, generated, json.dumps(report["settlement"]).encode("utf-8"))
    amounts = delivery.check_report(checked, policy)

    legs, inbox = root / "exchange", root / "delivery"
    legs.mkdir()
    inbox.mkdir()
    stages = exchange.exercise(opt, NONCE, a / "result", legs)
    handoff = delivery.deliver(opt / "verify_pair", a, inbox)
    require(stages["old_source_rejected"] and stages["verified_import_matches"]
            and stages["import_sha256"] == EXPECTED["d2.cbor"]
            and stages["signed_export"]["payload_sha256"] == handoff["payload_sha256"] == EXPECTED["s5.cbor"]
            and handoff["amounts"] == amounts and handoff["local_acknowledgments"] == 1
            and handoff["new_credit"] is False, "offline exchange or delivery mismatch")
    return dict(source_validators=1, destination_validators=4, destination_threshold=3,
                public_s1_nonce=int(NONCE), histories_identical=True, independent_verifiers_agree=True,
                capsule=report, exchange=stages, delivery=handoff, research_only=True,
                ledger_authority=False, succinct=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("tools", type=Path)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run(parser.parse_args().tools.resolve(strict=True), Path(tmp)), indent=2))
