"""Offline, zero-issuance operating budget. All amounts are integer atoms.

A period is one settlement batch. Fees and voluntary receipts are prefunded
before expenses. Only accumulated archive reserves stay locked across periods.
Shortfalls are unmet needs, not debt. A new phase resets the cost baseline.
"""

ACCOUNTS = ("validators", "archives", "maintenance")
FEES = ("minimum_service", "minimum_archive", "minimum_work_author")
SUPPLY = 4_096_000_000 * 10**24
MAX_PERIODS = 100_000
BPS = 10_000


def _fields(value, names, path):
    if type(value) is not dict or set(value) != set(names):
        raise ValueError(f"{path} must contain exactly {', '.join(names)}")


def _amount(value, path, limit=SUPPLY):
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError(f"{path} must be an integer in [0, {limit}]")
    return value


def _accounts(value, path, limit=SUPPLY):
    _fields(value, ACCOUNTS, path)
    return {k: _amount(value[k], f"{path}.{k}", limit) for k in ACCOUNTS}


def validate_policy(policy):
    """Validate the proposed fee floor and allocation of pledged service fees."""
    _fields(policy, (*FEES, "shares_bps"), "policy")
    total = sum(_amount(policy[k], k) for k in FEES)
    if any(policy[k] == 0 for k in FEES):
        raise ValueError("each fee must be positive")
    if not 3 < total <= 10**21:
        raise ValueError("fee total must be greater than 3 and at most 10^21")
    shares = _accounts(policy["shares_bps"], "shares_bps", BPS)
    if sum(shares.values()) != BPS:
        raise ValueError("shares_bps must sum to 10000")


def _ceil(n, d):
    return (n + d - 1) // d


def _minimum(costs, available, shares, service, pledge, capacity):
    """Invert both allocation floors, respecting all three separate accounts."""
    required = 0
    for k in ACCOUNTS:
        gap = costs[k] - available[k]
        if gap <= 0:
            continue
        if not shares[k] or not service or not pledge:
            return None
        pool = _ceil(gap * BPS, shares[k])
        required = max(required, _ceil(pool * BPS, service * pledge))
    return required if required <= capacity else None


def simulate(policy, scenario):
    """Return a per-period cash ledger and aggregate totals without issuing RLD."""
    validate_policy(policy)
    optional = ("available_supply", "existing_locked")
    if type(scenario) is not dict:
        raise ValueError("scenario must be an object")
    _fields(scenario, ("opening", "phases", *(k for k in optional if k in scenario)), "scenario")
    supply = _amount(scenario.get("available_supply", SUPPLY), "available_supply")
    existing = _amount(scenario.get("existing_locked", 0), "existing_locked", supply)
    initial = _accounts(scenario["opening"], "opening")
    if existing + sum(initial.values()) > supply:
        raise ValueError("opening and existing reserves exceed supply")
    phases = scenario["phases"]
    if type(phases) is not list or not phases:
        raise ValueError("phases must be a nonempty list")

    shares = policy["shares_bps"]
    fee = sum(policy[k] for k in FEES)
    service = policy["minimum_service"]
    balance = initial
    totals = {key: dict.fromkeys(ACCOUNTS, 0) for key in
              ("funding", "costs", "service_allocated", "paid", "shortfall")}
    locked = work = retained = total_fees = 0
    first = None
    rows = []
    for index, phase in enumerate(phases):
        name = f"phases[{index}]"
        _fields(phase, ("periods", "transactions", "pledged_bps", "funding",
                        "costs", "archive_growth"), name)
        count = _amount(phase["periods"], f"{name}.periods", MAX_PERIODS)
        if not count or len(rows) + count > MAX_PERIODS:
            raise ValueError(f"each phase must be positive, total at most {MAX_PERIODS} periods")
        tx = _amount(phase["transactions"], f"{name}.transactions")
        pledge = _amount(phase["pledged_bps"], f"{name}.pledged_bps", BPS)
        funding = _accounts(phase["funding"], f"{name}.funding")
        base = _accounts(phase["costs"], f"{name}.costs")
        growth = _amount(phase["archive_growth"], f"{name}.archive_growth")
        pool = tx * service * pledge // BPS
        allocation = {k: pool * shares[k] // BPS for k in ACCOUNTS}

        for offset in range(count):
            period = len(rows) + 1
            costs = base.copy()
            costs["archives"] += offset * growth
            available = {k: balance[k] + funding[k] for k in ACCOUNTS}
            # No same-period reuse of funds. Prior spending and unpledged
            # revenue may circulate again, but prior archive reserves cannot.
            capacity = (supply - existing - locked - sum(available.values())) // fee
            if tx > capacity:
                raise ValueError(f"period {period} requires funds exceeding supply")
            minimum = _minimum(costs, available, shares, service, pledge, capacity)
            recurring = _minimum(costs, funding, shares, service, pledge, capacity)
            cash = {k: available[k] + allocation[k] for k in ACCOUNTS}
            paid = {k: min(cash[k], costs[k]) for k in ACCOUNTS}
            closing = {k: cash[k] - paid[k] for k in ACCOUNTS}
            gap = {k: costs[k] - paid[k] for k in ACCOUNTS}
            if first is None and any(gap.values()):
                first = period
            locked += tx * policy["minimum_archive"]
            work += tx * policy["minimum_work_author"]
            retained += tx * service - sum(allocation.values())
            total_fees += tx * fee
            row = dict(period=period, transactions=tx, opening=balance.copy(),
                       funding=funding.copy(), costs=costs, service_allocated=allocation.copy(),
                       paid=paid, closing=closing, shortfall=gap, archive_locked=locked,
                       minimum_transactions=minimum, minimum_recurring_transactions=recurring)
            rows.append(row)
            for key, amounts in totals.items():
                for k in ACCOUNTS:
                    amounts[k] += row[key][k]
            balance = closing

    allocated = totals["service_allocated"]
    conserved = (
        total_fees == locked + work + retained + sum(allocated.values())
        and all(initial[k] + totals["funding"][k] + allocated[k]
                == totals["paid"][k] + balance[k] for k in ACCOUNTS)
        and all(totals["costs"][k] == totals["paid"][k] + totals["shortfall"][k]
                for k in ACCOUNTS)
    )
    if not conserved:
        raise ValueError("budget failed conservation checks")
    return dict(periods=rows, period_count=len(rows), first_shortfall_period=first,
                available_supply=supply, existing_locked=existing,
                opening=initial, closing=balance.copy(), total_fees=total_fees,
                archive_locked=locked, work_author=work, service_retained=retained,
                conserved=conserved, **totals)
