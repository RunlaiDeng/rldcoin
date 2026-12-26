#!/usr/bin/env python3
"""Count and reconcile recorded C06 observations; never certify a C06 run."""
from collections import Counter, defaultdict
import json
import re
import sys

SCHEMA = "rld-c06-observations-v1"
COUNT = 1000
SECOND = 1_000_000_000
DEADLINE = 5 * SECOND
RTT_LIMIT = 50_000_000
ATOMS = 10**24
AMOUNT = ATOMS // 20
MAX_BYTES = 1_048_576
MAX_TIME = (1 << 63) - 1
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}\Z")
DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,38})\Z")
INCIDENTS = ("rejected", "timeout", "error")
STATUSES = ("spendable", "confirmed_only", *INCIDENTS, "unfinished")


def need(condition, detail):
    if not condition:
        raise ValueError(detail)


def obj(value, fields, where):
    need(isinstance(value, dict) and value.keys() == set(fields.split()),
         where + ": unexpected or missing fields")
    return value


def seq(value, bound, where):
    need(isinstance(value, list) and len(value) <= bound, where + ": invalid or too many rows")
    return value


def label(value, where):
    need(isinstance(value, str) and LABEL.fullmatch(value), where + ": expected sanitized alias")
    return value


def integer(value, low, high, where):
    need(type(value) is int and low <= value <= high, where + ": invalid integer")
    return value


def amount(value, where):
    need(isinstance(value, str) and DECIMAL.fullmatch(value), where + ": expected decimal atoms")
    number = int(value)
    need(number < 1 << 128, where + ": amount exceeds u128")
    return number


def analyze(data):
    row = obj(data, "schema source_kind run_ref clock_ref applications_ref credits_ref "
              "balance_ref rtt_ref validator_ids rtt_pairs observed_until_ns "
              "initial_principal_atoms final_principal_atoms fees_atoms applications credits", "run")
    need(row["schema"] == SCHEMA, "unknown schema")
    kind = row["source_kind"]
    need(kind in ("synthetic", "reported_measurement"), "unknown source kind")
    for field in ("run_ref", "clock_ref", "applications_ref", "credits_ref", "balance_ref", "rtt_ref"):
        label(row[field], field)
    cutoff = integer(row["observed_until_ns"], 0, MAX_TIME, "observed_until_ns")
    initial = amount(row["initial_principal_atoms"], "initial_principal_atoms")
    remaining = amount(row["final_principal_atoms"], "final_principal_atoms")
    fee = amount(row["fees_atoms"], "fees_atoms")
    validators = [label(x, "validator") for x in seq(row["validator_ids"], 4, "validators")]
    need(len(validators) == len(set(validators)), "repeated validator")
    pairs = set()
    max_rtt = None
    for entry in seq(row["rtt_pairs"], 6, "rtt_pairs"):
        entry = obj(entry, "a b samples max_ns", "rtt pair")
        a, b = label(entry["a"], "rtt a"), label(entry["b"], "rtt b")
        pair = tuple(sorted((a, b)))
        need(a != b and a in validators and b in validators and pair not in pairs, "invalid RTT pair")
        pairs.add(pair)
        integer(entry["samples"], 1, MAX_TIME, "RTT samples")
        ns = integer(entry["max_ns"], 0, MAX_TIME, "RTT max_ns")
        max_rtt = ns if max_rtt is None else max(ns, max_rtt)

    apps = {}
    statuses = Counter()
    incidents = Counter()
    for entry in seq(row["applications"], COUNT, "applications"):
        entry = obj(entry, "id scheduled_ns complete_arrival_ns status requested_atoms incident_codes",
                    "application")
        ident = label(entry["id"], "application id")
        need(ident not in apps, "repeated application id")
        scheduled = integer(entry["scheduled_ns"], 0, cutoff, "scheduled_ns")
        arrived = integer(entry["complete_arrival_ns"], scheduled, cutoff, "complete_arrival_ns")
        state = entry["status"]
        need(state in STATUSES, "unknown application status")
        statuses[state] += 1
        codes = seq(entry["incident_codes"], len(INCIDENTS), "incident_codes")
        need(all(c in INCIDENTS for c in codes) and len(codes) == len(set(codes)),
             "invalid or repeated incident code")
        incidents.update(set(codes) | ({state} if state in INCIDENTS else set()))
        apps[ident] = (scheduled, arrived, state, amount(entry["requested_atoms"], "requested_atoms"))

    credits = defaultdict(list)
    credit_ids = set()
    credit_total = 0
    correct_credit_amounts = True
    for entry in seq(row["credits"], 2 * COUNT, "credits"):
        entry = obj(entry, "id application_id confirmed_ns spendable_ns credited_atoms", "credit")
        ident = label(entry["id"], "credit id")
        request = label(entry["application_id"], "credit application id")
        need(ident not in credit_ids, "repeated credit observation id")
        need(request in apps, "unmatched credit application")
        credit_ids.add(ident)
        _, arrival, state, _ = apps[request]
        need(state in ("spendable", "confirmed_only"), "credit conflicts with application status")
        conf = integer(entry["confirmed_ns"], arrival, cutoff, "confirmed_ns")
        spend = entry["spendable_ns"]
        if spend is not None:
            integer(spend, conf, cutoff, "spendable_ns")
        atomic = amount(entry["credited_atoms"], "credited_atoms")
        need(atomic > 0, "zero credit")
        correct_credit_amounts &= atomic == AMOUNT
        credit_total += atomic
        credits[request].append(spend)

    on_time = late = duplicate = 0
    for ident, (_, arrival, state, _) in apps.items():
        deposits = credits.get(ident, ())
        spends = [t for t in deposits if t is not None]
        need(bool(deposits) == (state in ("spendable", "confirmed_only")), "missing credit evidence")
        need(bool(spends) == (state == "spendable"), "missing or contradictory spendability observation")
        if len(deposits) > 1:
            duplicate += len(deposits) - 1
        elif spends:
            if spends[0] - arrival <= DEADLINE:
                on_time += 1
            else:
                late += 1

    planned = sorted(x[0] for x in apps.values())
    gates = {
        "four_validators_rtt_pairs": len(validators) == 4 and len(pairs) == 6
                                    and max_rtt is not None and max_rtt <= RTT_LIMIT,
        "recorded_cohort": len(apps) == COUNT and all(x[3] == AMOUNT for x in apps.values()),
        "one_second_schedule": len(planned) == COUNT
                               and all(b - a == SECOND for a, b in zip(planned, planned[1:])),
        "complete_five_second_observation_window": bool(apps)
                                                   and cutoff - max(x[1] for x in apps.values()) >= DEADLINE,
        "at_least_950_within_five_seconds": on_time >= 950,
        "zero_duplicate_credits": duplicate == 0,
        "principal_reconciles_to_50_rld": initial == 100 * ATOMS and remaining == 50 * ATOMS
                                         and credit_total + remaining == initial
                                         and correct_credit_amounts,
    }
    return {
        "analysis": "reported_arithmetic_only",
        "source_kind": kind,
        "provenance_verified": False,
        "c06_accepted": False,
        "observations": len(apps),
        "target_cohort": COUNT,
        "statuses": {s: statuses[s] for s in STATUSES},
        "applications_with_incident": {s: incidents[s] for s in INCIDENTS},
        "missing_applications": COUNT - len(apps),
        "spendable_within_5s": on_time,
        "spendable_after_5s": late,
        "duplicate_credit_events": duplicate,
        "max_reported_rtt_ns": max_rtt,
        "max_schedule_to_arrival_ns": max((x[1] - x[0] for x in apps.values()), default=None),
        "credit_total_atoms": str(credit_total),
        "final_principal_atoms": str(remaining),
        "reported_separate_fees_atoms": str(fee),
        "arithmetic_checks": gates,
        "recorded_arithmetic_matches": all(gates.values()),
    }


def unique(pairs):
    found = {}
    for key, value in pairs:
        need(key not in found, "duplicate JSON key")
        found[key] = value
    return found


def reject_constant(_):
    raise ValueError("non-finite JSON number")


def read_payload(stream):
    raw = stream.read(MAX_BYTES + 1)
    need(len(raw) <= MAX_BYTES, "input exceeds 1 MiB")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)


def main():
    try:
        summary = analyze(read_payload(sys.stdin.buffer))
    except (ValueError, RecursionError) as error:
        print("Invalid observation file: " + str(error), file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0  # The process reports arithmetic, not an acceptance verdict.


if __name__ == "__main__":
    sys.exit(main())
