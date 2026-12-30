#!/usr/bin/env python3
"""Read-only 30-day research status sampler. No payment or launch qualification."""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
import uuid


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "research-vm"))
import network
from v5_certs import verify_leaf

PROTOCOL = "RLD-PAYMENT-CTRL-5"
INTERVAL_MS = 60_000
SLOTS = 30 * 24 * 60
CLOCK_TOLERANCE_MS = 2_000
BODY_LIMIT = 65536
ERROR_FIELDS = ("last_error", "last_contact_error", "state_index_error")
STORES = ("mint_correspondence_storage", "mint_storage", "utxo_storage",
          "controller_storage", "service_storage", "definition_storage",
          "permanent_storage", "applied_storage", "receipt_storage", "native_history")
USAGE = ("accounted_bytes", "accounted_files", "cache_bytes", "cache_objects")
LIMITS = ("byte_limit", "file_limit", "cache_byte_limit", "cache_object_limit")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def object_from(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate_field")
        return obj

    def invalid(_):
        raise ValueError("invalid_number")

    require(0 < len(data) <= BODY_LIMIT, "body_size")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                       parse_constant=invalid, parse_float=invalid)
    require(isinstance(value, dict), "expected_object")
    return value


def identifier(value):
    return (isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)
            and value != "0" * 64)


def uint(value):
    return type(value) is int and 0 <= value < 2**64


def validate_plan(plan):
    require(plan["network"] == "research" and plan["protocol"] == PROTOCOL
            and identifier(plan["currency"]) and identifier(plan["source_digest"]),
            "invalid research pins")
    ports = plan["ports"]
    pins = plan.get("tls_pins")
    require(isinstance(pins, dict) and isinstance(ports, dict) and pins.keys() == ports.keys()
            and all(identifier(pin) for pin in pins.values()), "need V5 certificate pins")
    require(isinstance(ports, dict) and len(ports) == 3 and all(map(identifier, ports))
            and plan["currency"] not in ports
            and all(type(p) is int and 1024 <= p <= 65535 for p in ports.values())
            and len(set(ports.values())) == 3, "need three distinct domain IDs and local ports")


def make_plan(rld, descriptor, currency, domains, tls_dir):
    def inspect(*cmd):
        result = subprocess.run([str(rld.resolve(strict=True)), *cmd],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                check=True, timeout=30)
        return object_from(result.stdout)

    require(len(domains) == 3, "supply --domain ID=PORT three times")
    ports = {}
    for entry in domains:
        domain, _, port = entry.partition("=")
        require(port.isascii() and port.isdecimal(), "expected ID=PORT")
        ports[domain] = int(port)
    pins = {domain: hashlib.sha256(verify_leaf(network.private_file(tls_dir / f"{port}.pem"))).hexdigest()
            for domain, port in ports.items()}
    profile = inspect("profile")
    plan = dict(currency=currency, ports=ports, network="research", protocol=PROTOCOL,
                source_digest=profile["source_digest"], tls_pins=pins)
    validate_plan(plan)
    info = inspect("currency", "inspect", "--input", str(descriptor.resolve(strict=True)))
    require(info["network"] == "research" and info["currency"] == currency
            and info["initial_allocation_RLD"] == "0" and info["cap_RLD"] == "4096000000"
            and isinstance(profile["proof_profile"], dict) and profile["proof_profile"].get("backend") == network.FULL_REPLAY_BACKEND
            and info["proof"] == profile["proof_profile"], "research descriptor mismatch")
    return plan


def reader(plan, tls_dir):
    pins = {port: plan["tls_pins"][domain] for domain, port in plan["ports"].items()}

    def read(port):
        peer = dict(node=f"https://127.0.0.1:{port}", tls_certificate=str(tls_dir / f"{port}.pem"),
                    tls_pin=pins[port])
        try:
            return network.get(peer, network.STATUS, timeout=5)
        except network.Failure as exc:
            raise ValueError("tls_or_reply") from exc

    return read


def status(raw, plan, domain):
    row = object_from(raw)
    for field, expected in (("protocol", PROTOCOL), ("currency", plan["currency"]),
                            ("domain", domain), ("executable_source_digest", plan["source_digest"])):
        require(row[field] == expected, f"wrong_{field}")
    require(row["runtime_security_qualified"] is False
            and row["physical_stellar_route_qualified"] is False, "unexpected_qualification")
    require(identifier(row["checkpoint"]) and identifier(row["journal_head"]), "invalid_tip")
    for name in ("height", "queued", "unresolved_controllers"):
        require(uint(row[name]), "invalid_counter")
    receipt = row["latest_execution_receipt"]
    require(receipt is None or (uint(receipt) and receipt <= row["height"]), "invalid_receipt")
    # Keep only known public values and flags. Error strings can contain local paths.
    sample = {key: row[key] for key in ("height", "queued", "unresolved_controllers",
                                        "checkpoint", "journal_head", "latest_execution_receipt")}
    for key in ERROR_FIELDS:
        require(row[key] is None or isinstance(row[key], str), "invalid_error")
        sample[key] = row[key] is not None
    for name in STORES:
        store = row[name]
        require(isinstance(store, dict), "invalid_store")
        if "observation_available" in store:
            require(store["observation_available"] is False and isinstance(store["error"], str),
                    "invalid_store_failure")
            sample[name] = None
            continue
        require(all(uint(store[key]) for key in USAGE + LIMITS), "invalid_usage")
        sample[name] = {key: store[key] for key in USAGE + LIMITS}
        if name == "native_history":
            require(store["format"] == "RLD-VERIFIED-HISTORY-INDEX-8"
                    and uint(store["records"]), "invalid_history")
            sample[name]["records"] = store["records"]
    return sample


def clock():
    return time.time_ns() // 1_000_000, time.monotonic_ns() // 1_000_000


def open_db(path, mode):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=30)
    db.execute("PRAGMA foreign_keys = ON")
    if mode == "ro":
        db.execute("PRAGMA query_only = ON")
    else:
        db.execute("PRAGMA synchronous = FULL")
    return db


def initialize(path, plan):
    validate_plan(plan)
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with closing(open_db(path, "rw")) as db, db:
        db.executescript("""
        CREATE TABLE trial(id INTEGER PRIMARY KEY CHECK(id=1), start_ms INTEGER, plan TEXT);
        CREATE TABLE rounds(slot INTEGER PRIMARY KEY, session TEXT, wall_ms INTEGER, mono_ms INTEGER);
        CREATE TABLE samples(slot INTEGER REFERENCES rounds, domain TEXT, wall_ms INTEGER,
            mono_ms INTEGER, duration_ms INTEGER, failure TEXT, payload TEXT,
            PRIMARY KEY(slot, domain), CHECK((failure IS NULL) != (payload IS NULL)));
        CREATE TABLE clock_events(session TEXT, wall_ms INTEGER, mono_ms INTEGER, reason TEXT);
        """)
        db.execute("INSERT INTO trial VALUES (1,?,?)", (clock()[0], json.dumps(plan)))


def trial(db):
    start, raw = db.execute("SELECT start_ms, plan FROM trial WHERE id=1").fetchone()
    plan = object_from(raw.encode())
    validate_plan(plan)
    return start, plan


def discontinuity(before, after):
    wall = after[0] - before[0]
    mono = after[1] - before[1]
    return wall < 0 or mono < 0 or abs(wall - mono) > CLOCK_TOLERANCE_MS


def sample_round(db, start, plan, session, get):
    # Reserve the minute durably before any I/O. Missing sample rows survive a crash.
    with db:
        db.execute("BEGIN IMMEDIATE")
        now = clock()
        prev = db.execute("SELECT * FROM rounds ORDER BY slot DESC LIMIT 1").fetchone()
        slot = (now[0] - start) // INTERVAL_MS
        floor = prev[2] if prev else start
        if prev:
            last_end = db.execute(
                "SELECT max(wall_ms) FROM samples WHERE slot=? AND failure IS NULL", (prev[0],)
            ).fetchone()[0]
            floor = max(floor, last_end or 0)
        if now[0] < floor:
            event = "utc_rewind"
        elif prev and session == prev[1] and discontinuity(prev[2:], now):
            event = "clock_drift"
        else:
            event = None
        if event:
            db.execute("INSERT INTO clock_events VALUES (?,?,?,?)", (session, *now, event))
        elif slot >= SLOTS:
            return None
        elif prev and slot == prev[0]:
            return slot
        else:
            db.execute("INSERT INTO rounds VALUES (?,?,?,?)", (slot, session, *now))
    require(not event, "clock changed, verify UTC and resume")
    for domain, port in plan["ports"].items():
        before = clock()
        failure = payload = None
        if (before[0] - start) // INTERVAL_MS != slot:
            failure = "missed_slot"
        else:
            try:
                payload = json.dumps(status(get(port), plan, domain), separators=(",", ":"))
            except TimeoutError:
                failure = "timeout"
            except (OSError, http.client.HTTPException):
                failure = "transport"
            except (KeyError, TypeError, RecursionError, UnicodeError, json.JSONDecodeError):
                failure = "malformed"
            except ValueError as exc:
                # Parser errors may include remote text. Save only bounded reason codes.
                failure = str(exc) if re.fullmatch("[a-z_0-9]{1,48}", str(exc)) else "malformed"
        end = clock()
        shifted = discontinuity(now, before) or discontinuity(before, end)
        if shifted or (end[0] - start) // INTERVAL_MS != slot:
            failure, payload = failure or ("clock_drift" if shifted else "late_reply"), None
        with db:
            db.execute("INSERT INTO samples VALUES (?,?,?,?,?,?,?)",
                       (slot, domain, *end, end[1] - before[1], failure, payload))
            if shifted:
                db.execute("INSERT INTO clock_events VALUES (?,?,?,?)",
                           (session, *end, "clock_drift"))
        require(not shifted, "clock changed during sampling, verify UTC and resume")
    return slot


def run(path, once, tls_dir):
    with closing(open_db(path, "rw")) as db:
        start, plan = trial(db)
        get = reader(plan, tls_dir)
        session = uuid.uuid4().hex
        while True:
            slot = sample_round(db, start, plan, session, get)
            if slot is None or once:
                return
            wait_ms = start + (slot + 1) * INTERVAL_MS - clock()[0]
            time.sleep(max(0, min(INTERVAL_MS, wait_ms)) / 1000)


def percentiles(values):
    values.sort()
    return {f"p{p}": values[(len(values) * p - 1) // 100] if values else None
            for p in (50, 95, 99)}


def domain_report(db, domain, due):
    failures, warnings = Counter(), Counter()
    stores = {key: dict(unavailable=0, peak={}, peak_limit_fraction={}) for key in STORES}
    queues, controllers, gaps, timings = [], [], [], []
    valid = set()
    previous = None
    first = last = None
    moved = elapsed = pairs = unchanged = longest = 0
    rows = db.execute("""
        SELECT r.slot,r.session,s.wall_ms,s.mono_ms,s.duration_ms,s.failure,s.payload
        FROM rounds r LEFT JOIN samples s ON r.slot=s.slot AND s.domain=?
        ORDER BY r.slot""", (domain,))
    for slot, session, wall, mono, duration, failure, payload in rows:
        if payload is None:
            failures[failure or "interrupted_or_pending"] += 1
            continue
        row = json.loads(payload)
        height = row["height"]
        last = dict(slot=slot, wall_ms=wall, height=height, checkpoint=row["checkpoint"],
                    journal_head=row["journal_head"])
        if previous is None:
            first = last
            longest = slot
        else:
            old, old_session, old_mono = previous
            longest = max(longest, slot - old["slot"] - 1)
            delta = height - old["height"]
            if delta < 0:
                warnings["height_regression"] += 1
            elif delta == 0 and old["checkpoint"] != row["checkpoint"]:
                warnings["checkpoint_changed_at_same_height"] += 1
            elif (slot == old["slot"] + 1 and session == old_session and mono > old_mono
                  and not discontinuity((old["wall_ms"], old_mono), (wall, mono))):
                pairs += 1
                unchanged += int(delta == 0)
                moved += delta
                elapsed += mono - old_mono
        previous = (last, session, mono)
        valid.add(slot)
        queues.append(row["queued"])
        controllers.append(row["unresolved_controllers"])
        timings.append(duration)
        if row["latest_execution_receipt"] is not None:
            gaps.append(height - row["latest_execution_receipt"])
        for key in ERROR_FIELDS:
            if row[key]:
                warnings[key] += 1
        for name, stats in stores.items():
            obs = row[name]
            if obs is None:
                stats["unavailable"] += 1
                continue
            for usage, limit in zip(USAGE, LIMITS):
                peak = stats["peak"]
                peak[usage] = max(peak.get(usage, 0), obs[usage])
                if obs[limit]:
                    ratio = stats["peak_limit_fraction"]
                    ratio[usage] = max(ratio.get(usage, 0), obs[usage] / obs[limit])
            if name == "native_history" and obs["records"] != height:
                warnings["history_records_differ_from_height"] += 1

    longest = max(longest, due - last["slot"] - 1 if last else due)
    return valid, dict(
        valid_statuses=len(valid), failures=failures, warnings=warnings,
        longest_without_valid_status_slots=longest, first=first, last=last,
        adjacent_pairs=pairs, unchanged_height_pairs=unchanged, observed_ms=elapsed,
        height_increase=moved, height_per_second=moved * 1000 / elapsed if elapsed else None,
        status_poll_ms=percentiles(timings), queued_peak=max(queues, default=None),
        queued=percentiles(queues), unresolved_controllers_peak=max(controllers, default=None),
        receipt_sequence_gap_peak=max(gaps, default=None), no_receipt=len(valid) - len(gaps),
        stores=stores)


def report(path):
    with closing(open_db(path, "ro")) as db:
        db.execute("BEGIN")
        start, plan = trial(db)
        now = clock()[0]
        slots = [r[0] for r in db.execute("SELECT slot FROM rounds ORDER BY slot")]
        completed = min(SLOTS, max(0, (now - start) // INTERVAL_MS))
        # Do not erase past attempts if the collector's wall clock moved backwards.
        due = max(completed, slots[-1] + 1 if slots else 0)
        bounds = [-1, *slots, due]
        omitted = [(a + 1, b - 1) for a, b in zip(bounds, bounds[1:]) if b > a + 1]
        sessions = db.execute("SELECT count(DISTINCT session) FROM rounds").fetchone()[0]
        events = Counter(r[0] for r in db.execute("SELECT reason FROM clock_events"))
        last = db.execute("SELECT max(wall_ms) FROM samples").fetchone()[0]
        if now < max(start, last or 0, start + (slots[-1] * INTERVAL_MS if slots else 0)):
            events["report_clock_behind"] += 1
        domains = {}
        together = set(slots)
        for domain in plan["ports"]:
            valid, domains[domain] = domain_report(db, domain, due)
            together.intersection_update(valid)
        return dict(
            format="rld-research-status-v1", plan=plan, start_utc_ms=start, as_of_utc_ms=now,
            interval_ms=INTERVAL_MS, planned_slots=SLOTS, elapsed_whole_slots=completed,
            reserved_slots=len(slots), missing_slots=due - len(slots),
            missing_slot_ranges_inclusive=omitted, collector_sessions=sessions,
            clock_events=events, three_valid_statuses_in_slot=len(together), domains=domains,
            b08_qualified=False, independent_verification=False,
            payment_tps=None, payment_latency_ms=None, rejected_payments=None,
            proof_generation_ms=None, relay_bytes=None, cross_domain_backlog=None,
            recovery_time_ms=None, cost=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("--rld", type=Path, required=True)
    init.add_argument("--descriptor", type=Path, required=True)
    init.add_argument("--currency", required=True)
    init.add_argument("--domain", required=True, action="append", metavar="ID=PORT")
    collect = commands.add_parser("run")
    collect.add_argument("--once", action="store_true")
    for sub in (init, collect):
        sub.add_argument("--tls-dir", required=True, type=Path, help="trusted directory of PORT.pem files")
    for sub in (init, collect, commands.add_parser("report")):
        sub.add_argument("--db", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "init":
            initialize(args.db, make_plan(args.rld, args.descriptor, args.currency, args.domain, args.tls_dir))
        elif args.command == "run":
            run(args.db, args.once, args.tls_dir)
        else:
            print(json.dumps(report(args.db), sort_keys=True, indent=2))
    except (network.Failure, ValueError, TypeError, KeyError, OSError, sqlite3.Error, RecursionError,
            subprocess.SubprocessError) as exc:
        print(f"Research sampler stopped. {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
