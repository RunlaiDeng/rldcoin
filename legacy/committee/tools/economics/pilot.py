"""B10 parallel books. All orders are final, settled net of refunds, in one local domain."""

from datetime import date

from issuance import monetary_terms
from records import CAP, amount, count, fields, require, token

COSTS = ("proof", "verification", "bandwidth", "custody", "labor", "capital", "expected_loss")


def day(value):
    require(isinstance(value, str), "date expected")
    parsed = date.fromisoformat(value)
    require(value == parsed.isoformat(), "expected YYYY-MM-DD")
    return parsed


def ratio(part, total):
    return part * 10_000 // total if total else None


def pilot(book):
    fields(book, ("format", "mode", "domain", "monetary_terms", "opening_atoms", "cycles"), "pilot")
    require(book["format"] == "rld-parallel-books-v2", "wrong pilot format")
    require(book["monetary_terms"] == monetary_terms(), "pilot monetary profile mismatch")
    token(book["domain"], "domain")
    opening = book["opening_atoms"]
    require(isinstance(opening, dict) and 3 <= len(opening) <= 64, "expected 3-64 parties")
    actors = [token(a, "participant") for a in opening]
    names = {a.casefold() for a in actors}
    require(len(names) == len(actors) and "reviewer" not in names, "duplicate or reserved party")
    if book["mode"] == "documented":
        require(book["domain"] != "SampleDomain" and not names.intersection(
            {"samplea", "sampleb", "samplec"}), "replace demonstration parties and domain")
    balances = {a: amount(opening[a], "opening") for a in actors}
    require(sum(balances.values()) <= CAP, "opening exceeds issuance budget")
    cycles = book["cycles"]
    require(isinstance(cycles, list) and 3 <= len(cycles) <= 120, "need 3-120 consecutive cycles")
    seen, flags, routes = set(), set(), {}
    previous, sources, summaries = None, [], []
    for c in cycles:
        fields(c, ("start", "end", "orders", "refused", "evidence"), "cycle")
        start, end = day(c["start"]), day(c["end"])
        require(end > start and previous in (None, start), "overlap, gap or empty cycle")
        if book["mode"] == "documented":
            require(end <= date.today(), "unfinished reporting period")
        previous = end
        sources.append(c["evidence"])
        orders, refused = c["orders"], c["refused"]
        require(isinstance(orders, list) and orders and isinstance(refused, list), "invalid cycle")
        start_total = sum(balances.values())
        remaining, buying, selling = {}, set(), set()
        income = {a: 0 for a in actors}
        repeat = {a: 0 for a in actors}
        fees = grants = refunds = full_cost = baseline = 0
        chain = False
        details = []
        last_day = start
        for o in orders:
            fields(o, ("id", "date", "buyer", "seller", "service", "unit", "quantity",
                       "quote_atoms", "refund_atoms", "subsidy_atoms", "fee_atoms",
                       "cost_atoms", "baseline_atoms", "extra_offline_margin_atoms",
                       "reuse", "evidence"), "order")
            dt = day(o["date"])
            require(last_day <= dt < end, "order outside period or out of sequence")
            last_day = dt
            oid = token(o["id"], "order")
            require(oid not in seen, "order already counted")
            seen.add(oid)
            sources.append(o["evidence"])
            buyer = token(o["buyer"], "buyer")
            seller = token(o["seller"], "seller")
            require(buyer in balances and seller in balances and buyer != seller, "invalid parties")
            service, unit = token(o["service"], "service"), token(o["unit"], "service unit")
            gross = count(o["quantity"], "delivered units", 1) * amount(o["quote_atoms"], "quote", 1)
            refund = amount(o["refund_atoms"], "refund")
            grant = amount(o["subsidy_atoms"], "subsidy")
            require(gross <= CAP and refund + grant <= gross, "invalid net consideration")
            net = gross - refund - grant
            # A v4 monetary transfer pays at least four atoms. The bound on
            # configured minima does not limit a payer's actual voluntary fee.
            fee = amount(o["fee_atoms"], "fee", 4)
            require(net + fee <= CAP, "oversized payment")
            fees += fee
            grants += grant
            refunds += refund
            if net:
                buying.add(buyer)
                selling.add(seller)
            if grant:
                flags.add("SUBSIDIZED_ORDERS")
            # An earlier paid invoice can fund multiple smaller purchases only up to its net.
            reused = 0
            require(isinstance(o["reuse"], dict), "named earlier receipts required")
            for ref, value in o["reuse"].items():
                used = amount(value, "reused atoms", 1)
                require(ref in remaining, "unknown, future or out-of-cycle receipt")
                upstream, owner, unspent = remaining[ref]
                require(owner == buyer and used <= unspent, "unowned or depleted receipt")
                remaining[ref] = (upstream, owner, unspent - used)
                reused += used
                if upstream != seller:
                    chain = True
            require(reused <= net, "reuse exceeds purchase price")
            balances[buyer] -= net - reused + fee
            require(balances[buyer] >= 0, "insufficient opening funds for fees or principal")
            remaining[oid] = (buyer, seller, net)
            income[seller] += net
            repeat[buyer] += reused
            fields(o["cost_atoms"], COSTS, "costs without payment fee")
            cost = fee + sum(amount(o["cost_atoms"][k], k) for k in COSTS)
            original = amount(o["baseline_atoms"], "baseline")
            additional = amount(o["extra_offline_margin_atoms"], "offline margin")
            require(original == 0 or additional == 0, "cannot claim both savings and new orders")
            require(additional <= net, "offline margin exceeds net proceeds")
            full_cost += cost
            baseline += original
            route = (buyer, seller, service, unit)
            line = routes.setdefault(route, {"baseline": 0, "cost": 0, "extra_margin": 0})
            line["baseline"] += original if net else 0
            line["cost"] += cost
            line["extra_margin"] += additional
            details.append({"id": oid, "buyer": buyer, "seller": seller, "service": service,
                            "unit": unit, "quantity": o["quantity"], "quote_atoms": o["quote_atoms"],
                            "eligible_income_atoms": str(net), "simulated_respend_atoms": str(reused),
                            "full_cost_atoms": str(cost), "subsidy_atoms": str(grant)})
        for _, who, left in remaining.values():
            balances[who] += left
        require(sum(balances.values()) + fees == start_total, "flow mismatch")
        require(all(repeat[a] <= income[a] for a in actors), "income overstated")
        parties = set(actors)
        if buying != parties or selling != parties or not chain:
            flags.add("MISSING_THREE_PARTY_CHAIN")
        rate = ratio(sum(repeat.values()), sum(income.values()))
        if rate is None or rate < 3000:
            flags.add("BELOW_RESPEND_TARGET" if rate is not None else "ZERO_ELIGIBLE_INCOME")
        reasons = {}
        refused_count = refused_amount = 0
        for item in refused:
            fields(item, ("reason", "count", "total_atoms"), "refusals")
            reason = token(item["reason"], "reason")
            require(reason not in reasons, "repeated refusal reason")
            n = count(item["count"], "refusals", 1)
            rejected = amount(item["total_atoms"], "refused amount", 1)
            refused_count += n
            refused_amount += rejected
            reasons[reason] = {"count": n, "total_atoms": str(rejected)}
        summaries.append({
            "start": c["start"], "end_exclusive": c["end"], "orders": details,
            "respend_bps": rate, "fees_atoms": str(fees), "full_cost_atoms": str(full_cost),
            "baseline_atoms": str(baseline), "refund_atoms": str(refunds),
            "subsidy_atoms": str(grants), "refusals": reasons,
            "refused_atoms": str(refused_amount),
            "refusal_count_bps": ratio(refused_count, refused_count + len(orders)),
            "closing_atoms": {a: str(n) for a, n in balances.items()},
            "participant_respend_bps": {a: ratio(repeat[a], income[a]) for a in actors},
            "net_income_atoms": str(sum(income.values())), "respend_atoms": str(sum(repeat.values())),
        })
    improvements, route_totals = [], []
    for route, line in sorted(routes.items()):
        route_totals.append({"route": list(route), "comparable_baseline_atoms": str(line["baseline"]),
                             "cost_atoms": str(line["cost"]),
                             "extra_offline_margin_atoms": str(line["extra_margin"])})
        if (line["cost"] < line["baseline"] or
                (line["extra_margin"] > 0 and line["cost"] <= line["baseline"] + line["extra_margin"])):
            improvements.append(list(route))
    if not improvements:
        flags.add("NO_ROUTE_COST_OR_OFFLINE_BENEFIT")
    return ({"monetary_terms": monetary_terms(), "domain": book["domain"], "cycles": summaries, "review_flags": sorted(flags),
             "route_totals": route_totals, "routes_with_modelled_benefit": improvements, "adoption": "NOT_ESTABLISHED",
             "scope": "B10_PARALLEL_ACCOUNTING_ONLY"}, (*actors, "reviewer"), sources)
