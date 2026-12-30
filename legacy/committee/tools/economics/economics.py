"""Reproducible planning and parallel accounting. Never deploy or sign a transaction."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from issuance import MAX_MONETARY_FEE, REWARD, monetary_terms
from pilot import pilot
from records import ATOMS, CAP, amount, authenticate, count, fields, hex64, parse, read_bytes, require, token

OWNERS = ("service_owner", "archive_owner", "archive_custodians")
ROLES = ("service", "work_author", "archive")
COSTS = (*ROLES, "archive_cash")
MINIMA = tuple("minimum_" + r for r in ROLES)


def owner_keys(owners):
    fields(owners, OWNERS, "fee owners")
    keys = set()
    for name, owner in owners.items():
        fields(owner, ("threshold", "keys"), name)
        ids = owner["keys"]
        require(isinstance(ids, list) and 1 <= len(ids) <= 16, "invalid owner key count")
        require(count(owner["threshold"], "threshold", 1) <= len(ids), "invalid threshold")
        for key in ids:
            hex64(key, "owner key")
        require(ids == sorted(set(ids)), "owner keys must be sorted and unique")
        keys.update(ids)
    return keys


def ceil_div(a, b):
    return (a + b - 1) // b


def plan(p, candidate=None):
    required = {"format", "mode", "domain", "monetary_terms", "cost_unit", "period_days", "base_payments",
                "low_payments", "units_per_rld", "floor_units_per_rld", "costs", "startup",
                "legacy_reserve", "owners", "max_fee_atoms", "cost_evidence", "authority_evidence"}
    if isinstance(p, dict) and "archive_settlement" in p:
        required.add("archive_settlement")
    fields(p, required, "plan")
    require(p["format"] == "rld-cost-plan-v2", "wrong cost format")
    require(p["monetary_terms"] == monetary_terms(), "plan monetary profile mismatch")
    token(p["domain"], "domain")
    token(p["cost_unit"], "cost unit")
    count(p["period_days"], "period days", 1)
    low = count(p["low_payments"], "low payments", 1)
    base = count(p["base_payments"], "base payments", 1)
    require(low < base, "low volume must be positive and below base volume")
    price = amount(p["units_per_rld"], "units per RLD", 1)
    floor = amount(p["floor_units_per_rld"], "floor units per RLD", 1)
    require(floor <= price, "floor price exceeds base price")
    limit = amount(p["max_fee_atoms"], "user fee ceiling", 1)
    keys = owner_keys(p["owners"])
    if p["mode"] == "documented":
        require(p["domain"] != "SampleDomain", "replace demonstration domain")
        require(not keys.intersection({d * 64 for d in "123"}), "replace demo owner keys")
    fields(p["costs"], COSTS, "costs")
    costs = {}
    for role, line in p["costs"].items():
        fields(line, ("fixed", "per_payment"), role)
        costs[role] = (amount(line["fixed"], role), amount(line["per_payment"], role))
    require(sum(costs["service"]) > 0 and sum(costs["archive"]) > 0,
            "service costs and future storage obligations must be priced")

    # Old plans retain the standard fee-bearing path. Never infer prepaid settlement.
    settlement = p.get("archive_settlement", {"path": "ordinary_fees"})
    require(isinstance(settlement, dict), "invalid settlement plan")
    path = settlement.get("path")
    require(path in ("ordinary_fees", "prepaid_full", "unpriced"), "unknown archive path")
    fixed = variable = 0
    if path == "prepaid_full":
        fields(settlement, ("path", "fixed", "per_payment", "evidence"), "prepaid handling")
        fixed = amount(settlement["fixed"], "fixed prepaid handling cost")
        variable = amount(settlement["per_payment"], "variable prepaid handling cost")
        require(fixed + variable > 0, "price external settlement work or declare unpriced")
    else:
        fields(settlement, ("path",), "archive settlement")

    def budget(n):
        totals = {role: fixed + n * unit for role, (fixed, unit) in costs.items()}
        # Current storage invoices belong to the operator budget. Future contracts are locked.
        totals["service"] += totals.pop("archive_cash") + fixed + n * variable
        return totals

    legacy = p["legacy_reserve"]
    fields(legacy, ("locked_atoms", "obligations_units"), "legacy reserve")
    locked = amount(legacy["locked_atoms"], "legacy locked")
    due = amount(legacy["obligations_units"], "legacy obligations")
    start = p["startup"]
    fields(start, ("periods", "setup_units", "committed_cash_units"), "startup")
    periods = count(start["periods"], "startup periods", 1)
    cash = amount(start["committed_cash_units"], "startup cash")
    needed = amount(start["setup_units"], "setup") + periods * budget(0)["service"]
    startup = {"zero_issuance": True, "periods": periods, "required_units": str(needed),
               "settlement_fixed_in_service_units": str(periods * fixed) if path != "unpriced" else None,
               "committed_external_units": str(cash), "shortfall_units": str(max(0, needed - cash))}
    target = budget(low)
    minimum = {name: max(1, ceil_div(target[role] * ATOMS, floor * low))
               for role, name in zip(ROLES, MINIMA)}
    # The monetary profile rejects the research default of 1 + 1 + 1 atoms.
    if sum(minimum.values()) == 3:
        minimum["minimum_service"] += 1
    if candidate is None:
        candidate = {**p["owners"], **{k: str(v) for k, v in minimum.items()}}
    fields(candidate, (*OWNERS, *MINIMA), "FeePolicy")
    owner_keys({k: candidate[k] for k in OWNERS})
    require(all(candidate[k] == p["owners"][k] for k in OWNERS), "unauthorized fee owners")
    fees = {role: amount(candidate[key], key, 1) for role, key in zip(ROLES, MINIMA)}
    total = sum(fees.values())
    require(total < CAP, "fee leaves no room for a positive principal")

    # Fixed + linear costs. Only the service recipient can pay current invoices.
    # Keep the per-payment contribution as a rational until the final division.
    service_fixed = budget(0)["service"]
    service_variable = budget(1)["service"] - service_fixed

    def scenario(n, value):
        required = budget(n)
        rows = {}
        for role, per in fees.items():
            gross = n * per
            # Round receipts down once per ledger. Never use locked tokens as spendable funds.
            units = gross * value // ATOMS
            rows[role] = {"fees_atoms": str(gross), "budget_units": str(required[role]),
                          "estimated_units": str(units),
                          "coverage_bps": str(units * 10000 // required[role]) if required[role] else None,
                          "shortfall_units": str(max(0, required[role] - units))}
        require(sum(int(r["fees_atoms"]) for r in rows.values()) == n * total, "fee imbalance")
        margin = fees["service"] * value - service_variable * ATOMS
        if margin > 0:
            threshold = max(1, ceil_div(service_fixed * ATOMS, margin))
        elif margin == 0 and service_fixed == 0:
            threshold = 1
        else:
            threshold = None
        rows["service"].update({
            "break_even_payments": str(threshold) if threshold is not None else None,
            "break_even_units_per_rld": str(ceil_div(required["service"] * ATOMS,
                                                    n * fees["service"])),
        })
        return {"payments": n, "units_per_rld": str(value), "fees_atoms": str(n * total),
                "service_cash": rows["service"], "prior_author_pool": rows["work_author"],
                "new_archive_locked": rows["archive"],
                "prepaid_handling_in_service_units": str(fixed + n * variable)
                if path != "unpriced" else None,
                "current_archive_cash_in_service_units": str(costs["archive_cash"][0]
                                                            + n * costs["archive_cash"][1]),
                "legacy_archive_shortfall_units": str(max(0, due - locked * value // ATOMS)),
                "archive_exceeds_lifetime_cap": locked + n * fees["archive"] > CAP}

    scenarios = {"base": scenario(base, price), "low_volume_and_price": scenario(low, floor),
                 "low_volume_half_floor": scenario(low, floor // 2), "no_exchange": scenario(base, 0)}
    flags = []
    if path == "unpriced":
        flags.append("ARCHIVE_SETTLEMENT_UNPRICED")
    if total <= 3:
        flags.append("RESEARCH_ONLY_THREE_ATOM_MINIMUM")
    if total > MAX_MONETARY_FEE:
        flags.append("MINIMA_EXCEED_MONETARY_FEE_CEILING")
    if needed > cash:
        flags.append("STARTUP_CASH_SHORTFALL")
    if total > limit:
        flags.append("FEE_EXCEEDS_USER_CEILING")
    for label in ("base", "low_volume_and_price"):
        row = scenarios[label]
        for role in ("service_cash", "prior_author_pool", "new_archive_locked"):
            if int(row[role]["shortfall_units"]):
                flags.append(f"{label}.{role}.shortfall")
        if int(row["legacy_archive_shortfall_units"]):
            flags.append(f"{label}.unfunded_previous_contracts")
        if row["archive_exceeds_lifetime_cap"]:
            flags.append(f"{label}.archive_above_supply_cap")
    report = {
        "domain": p["domain"], "cost_unit": p["cost_unit"], "period_days": p["period_days"],
        "startup": startup, "scenarios": scenarios, "total_fee_atoms": str(total),
        "max_fee_atoms": str(limit), "legacy_locked_atoms": str(locked),
        "monetary_max_fee_atoms": str(MAX_MONETARY_FEE),
        "monetary_terms": monetary_terms(),
        "minimum_fee_sets_per_reward": str(REWARD // total),
        "example_two_payments_atoms": {
            "reward": str(REWARD), "first_recipient": str(total + 1),
            "first_change": str(REWARD - 2 * total - 1), "second_recipient": "1",
            "fee_each": str(total),
        } if 3 < total <= MAX_MONETARY_FEE else None,
        "legacy_obligations_units": str(due),
        "required_minima_atoms": {k: str(v) for k, v in minimum.items()},
        "funding_gaps": flags, "mint_subsidy_in_operating_budget_atoms": "0",
        "archive_settlement": {
            "selected_path": path,
            "native_receipt": "NOT_CHECKED",
            "paid_atoms": None,
            "operating_cash_credit_atoms": "0",
            "ordinary_same_rate_topup_for_one_atom_payout": str(total + 1 - fees["archive"]),
            "prepaid_terms_if_eligible": {
                "family": "0" * 64,
                "beneficiary": "LOCAL_DOMAIN",
                "components": "EXACT_CONTRACT_BALANCE_VECTOR",
                "required_policies": ["archive_owner", "archive_custodians"],
                "single_output_to": "archive_custodians",
                "amount": "FULL_POSITIVE_CONTRACT_BALANCE",
                "fees": [],
                "new_archive_lock_atoms": "0",
            } if path == "prepaid_full" else None,
        },
        "restrictions": ["PRIOR_AUTHOR_POOL_IS_NOT_ACTIVE_MINER_INCOME",
                         "ARCHIVE_LOCKS_ARE_NOT_CASH_OR_PROOF_OF_RELEASE",
                         "PRICES_AND_VOLUME_ARE_ASSUMPTIONS", "NO_AUTOMATIC_APPROVAL"],
    }
    return report, candidate, keys


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "pilot"):
        sub = commands.add_parser(name)
        sub.add_argument("record", type=Path)
        sub.add_argument("--roster", type=Path, help="out-of-band business signer roster")
        if name == "plan":
            group = sub.add_mutually_exclusive_group()
            group.add_argument("--policy-in", type=Path, help="evaluate an existing Rust FeePolicy")
            group.add_argument("--policy-out", type=Path, help="write a new reviewed-input draft")
    args = parser.parse_args(argv)
    try:
        raw = read_bytes(args.record)
        record = parse(raw)
        if args.command == "plan":
            existing = parse(read_bytes(args.policy_in)) if args.policy_in else None
            require(not args.policy_in or existing is not None, "empty policy")
            report, policy, keys = plan(record, existing)
            roles = ("operator", "reviewer")
            sources = [record["cost_evidence"], record["authority_evidence"]]
            if report["archive_settlement"]["selected_path"] == "prepaid_full":
                sources.append(record["archive_settlement"]["evidence"])
            report["policy_source"] = "provided" if existing is not None else "calculated"
            encoding = (json.dumps(policy, indent=2, sort_keys=True) + "\n").encode()
            report["canonical_policy_sha256"] = hashlib.sha256(encoding).hexdigest()
            if args.policy_in:
                report["provided_minima_atoms"] = {k: policy[k] for k in MINIMA}
        else:
            report, roles, sources = pilot(record)
            keys = ()
        report["attestations"] = authenticate(record, raw, args.record.parent, args.roster,
                                                roles, sources, keys)
        report["acceptance"] = "NOT_ASSESSED"
        if args.command == "plan" and args.policy_out:
            require(record["mode"] == "documented", "example policy export is disabled")
            require(not report["funding_gaps"], "unfunded or unaffordable draft")
            with args.policy_out.open("xb") as out:
                out.write(encoding)
            report["draft_written"] = str(args.policy_out)
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
        if report.get("funding_gaps") or report.get("review_flags"):
            return 2
        return 0
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        print(f"Rejected: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
