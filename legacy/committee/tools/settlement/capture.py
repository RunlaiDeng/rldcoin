#!/usr/bin/env python3
"""Collect public, read-only research evidence. This does not verify settlement."""
import argparse
import http.client
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "research-vm"))
import network
from genesis import PROFILE

PLAN_LIMIT = 16384
HEX_ID = re.compile(r"[0-9a-f]{64}")
FIELDS = {"currency", "domain", "genesis", "operations", "parties", "outputs", "payments", "fees"}
REWARD = 10**24  # One V5 research Mint, in atoms.


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    value = dict(pairs)
    require(len(pairs) == len(value), "duplicate JSON field")
    return value


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def identifier(value):
    return isinstance(value, str) and HEX_ID.fullmatch(value) and int(value, 16) != 0


def plan_from(raw):
    require(len(raw) <= PLAN_LIMIT, "oversized plan")
    plan = parse(raw)
    require(isinstance(plan, dict) and set(plan) == FIELDS, "unexpected or absent plan field")
    ids = [plan["currency"], plan["domain"], plan["genesis"]]
    for name in ("operations", "parties", "outputs"):
        require(isinstance(plan[name], list) and len(plan[name]) == 3, f"three {name} required")
        ids.extend(plan[name])
    require(all(map(identifier, ids)) and len(set(ids)) == len(ids), "nonzero distinct IDs required")
    for name, count in (("payments", 2), ("fees", 3)):
        values = plan[name]
        require(isinstance(values, list) and len(values) == count, f"wrong number of {name}")
        require(all(isinstance(x, str) and re.fullmatch("[1-9][0-9]{0,23}", x) for x in values),
                f"positive decimal atomic strings required for {name}")
    first, second = map(int, plan["payments"])
    fees = sum(map(int, plan["fees"]))
    require(REWARD >= first + fees and first >= second + fees, "insufficient input after fees")
    return plan


def status(data, plan):
    row = parse(data)
    require(isinstance(row, dict) and row.get("protocol") == "RLD-PAYMENT-CTRL-5"
            and row.get("currency") == plan["currency"]
            and row.get("domain") == plan["domain"], "unexpected currency or domain")
    require(type(row.get("height")) is int and row["height"] == 3
            and type(row.get("latest_execution_receipt")) is int
            and row["latest_execution_receipt"] == 3, "need three blocks with current receipt")
    require(identifier(row.get("checkpoint")) and identifier(row.get("journal_head")),
            "unidentified tip")
    return row


def collect(raw, ports, output, get):
    """Collect through an explicit reader. The CLI always supplies pinned HTTPS."""
    plan = plan_from(raw)
    require(len(ports) == 2 and all(type(p) is int and 1024 <= p <= 65535 for p in ports)
            and ports[0] != ports[1], "need two distinct loopback ports")
    # A failed attempt leaves its evidence in a separate, explicitly incomplete directory.
    output.mkdir(mode=0o700)
    (output / "plan.json").write_bytes(raw)
    tips = []
    for name, port in zip(("validator", "observer"), ports):
        target = output / name
        target.mkdir(mode=0o700)
        first = status(get(port, "status"), plan)
        require(not tips or (first["checkpoint"] == tips[0]["checkpoint"]
                             and first["journal_head"] != tips[0]["journal_head"]),
                "different checkpoint or identical journal")
        (target / "initial.cbor").write_bytes(get(port, "initial"))
        (target / "blocks.cbor").write_bytes(get(port, "blocks?after=0&limit=4"))
        for at, key in enumerate(plan["outputs"], start=1):
            route = f"state-proof?at={at}&collection=outputs&key="
            (target / f"credit-{at}.cbor").write_bytes(get(port, route + key))
            if at > 1:
                previous = plan["outputs"][at - 2]
                (target / f"spent-{at}.cbor").write_bytes(get(port, route + previous))
        last = status(get(port, "status"), plan)
        require(first["checkpoint"] == last["checkpoint"], "checkpoint changed during capture")
        (target / "status.json").write_text(json.dumps(last, sort_keys=True), encoding="utf-8")
        tips.append(last)
    require(tips[0]["journal_head"] != tips[1]["journal_head"], "identical journals")
    (output / "COLLECTED").write_text("unverified research capture v1\n", encoding="ascii")


def collect_pinned(raw, work, output):
    plan = plan_from(raw)
    work = network.check_folder(work).resolve(strict=True)
    session = network.load(work / "endpoints.json")
    bindings = {k: plan[k] for k in ("currency", "domain", "genesis")}
    bindings["source_digest"] = parse(PROFILE.read_bytes())["source_digest"]
    _, ports = network.endpoints(work, bindings, session)
    peers = {ports[name]: session[name] for name in ("validator", "observer")}

    def read(port, path):
        body = network.get(peers[port], "/v1/" + path, timeout=60)
        if path == "status":
            require(status(body, plan).get("executable_source_digest") == bindings["source_digest"],
                    "unexpected source digest")
        return body

    collect(raw, [ports["validator"], ports["observer"]], output, get=read)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True, help="Private V5 research network directory")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        with args.plan.open("rb") as stream:
            raw = stream.read(PLAN_LIMIT + 1)
        collect_pinned(raw, args.work, args.output)
    except (network.Failure, KeyError, TypeError, ValueError, OSError,
            http.client.HTTPException, RecursionError) as exc:
        print(f"Capture failed: {exc}", file=sys.stderr)
        return 1
    print("Collected unverified public evidence only. Run the Rust settlement example to verify.")
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
