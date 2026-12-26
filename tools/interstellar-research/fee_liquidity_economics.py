#!/usr/bin/env python3
"""Isolated economic sensitivity fixture. No protocol, balances, or network I/O."""

from collections.abc import Iterable
from fractions import Fraction
import json

ATOMS_PER_RLD = 10**24
ATOMS_PER_MICRO_RLD = 10**18
ONE_WAY_DAYS = Fraction("4.24") * Fraction("365.25")  # scenario Julian years


def mean_open_amount(
    releases: Iterable[tuple[int, int]], delay: Fraction, start: int, stop: int
) -> Fraction:
    """Time-weight outstanding amount of regularly or irregularly released cohorts.

    Live interval is [release, release + delay). Delay may mean physical delivery
    or payer observation, but the two interpretations must never be pooled.
    """
    if delay < 0 or stop <= start:
        raise ValueError("positive observation duration and nonnegative delay required")
    weighted = Fraction()
    for release_day, amount in releases:
        if amount <= 0:
            raise ValueError("cohorts must carry a positive amount")
        overlap = min(stop, release_day + delay) - max(start, release_day)
        if overlap > 0:
            weighted += amount * overlap
    return weighted / (stop - start)


def unreplenished_export_budget(
    opening_atoms: int, release_atoms: int, attempts: int
) -> tuple[int, int, int]:
    """Finite source allocation only; no assumed inflows, refund or recovery."""
    if opening_atoms < 0 or release_atoms <= 0 or attempts < 0:
        raise ValueError("invalid budget or demand")
    approved = min(attempts, opening_atoms // release_atoms)
    return approved, attempts - approved, opening_atoms - approved * release_atoms


def fee_day(
    volume: int, fees_atoms: dict[str, int], costs_atoms: dict[str, int]
) -> tuple[dict[str, int], dict[str, int]]:
    """Fixed scenario allocations; a work-author share is not operator income."""
    services = {"consensus", "verification", "archive"}
    if (
        volume < 0
        or fees_atoms.keys() != services | {"work_author"}
        or costs_atoms.keys() != services
        or any(amount <= 0 for amount in fees_atoms.values())
        or any(amount < 0 for amount in costs_atoms.values())
    ):
        raise ValueError("invalid volume, fee allocation or operating cost")
    revenues = {role: volume * fee for role, fee in fees_atoms.items()}
    margins = {role: revenues[role] - cost for role, cost in costs_atoms.items()}
    return revenues, margins


def fee_break_even_volumes(
    fees_atoms: dict[str, int], costs_atoms: dict[str, int]
) -> tuple[dict[str, int], int]:
    """Returns per-role and hypothetical pooled operating break-even volumes."""
    fee_day(0, fees_atoms, costs_atoms)

    def ceildiv(n: int, d: int) -> int:
        return (n + d - 1) // d

    by_role = {role: ceildiv(cost, fees_atoms[role]) for role, cost in costs_atoms.items()}
    pooled = ceildiv(sum(costs_atoms.values()), sum(fees_atoms[r] for r in costs_atoms))
    return by_role, pooled


def funded_full_days(initial_reserve_atoms: int, daily_margin_atoms: int) -> int | None:
    """Full bills coverable, assuming same-day income is available before the bill."""
    if initial_reserve_atoms < 0:
        raise ValueError("invalid reserve")
    if daily_margin_atoms >= 0:
        return None  # no drawdown within this constant-input scenario
    return initial_reserve_atoms // -daily_margin_atoms


def scenario() -> dict:
    releases = [(day, ATOMS_PER_RLD) for day in range(4010)]
    # A whole number of daily periods, after the physical and return windows warm up.
    start, stop = 4000, 4010
    physical = mean_open_amount(releases, ONE_WAY_DAYS, start, stop)
    observation = mean_open_amount(releases, 2 * ONE_WAY_DAYS, start, stop)
    approved, denied, source_remaining = unreplenished_export_budget(
        1000 * ATOMS_PER_RLD, ATOMS_PER_RLD, 2000
    )
    micro = ATOMS_PER_MICRO_RLD
    split = {"consensus": 2 * micro, "verification": micro, "archive": 3 * micro,
             "work_author": micro}
    costs = {"consensus": 35 * micro, "verification": 25 * micro, "archive": 60 * micro}
    fees_20, margins_20 = fee_day(20, split, costs)
    fees_10, margins_10 = fee_day(10, split, costs)
    by_role, pooled_break_even = fee_break_even_volumes(split, costs)
    reserve = 1000 * micro
    runway = funded_full_days(reserve, margins_10["archive"])
    return {
        "scope": "synthetic_warm_steady_flow_and_fixed_fee_cost_sensitivity",
        "flow": {
            "daily_released_rld": 1,
            "one_way_days": str(ONE_WAY_DAYS),
            "observation_window_days": [start, stop],
            "physical_mean_in_flight_atoms": str(physical),
            "payer_mean_result_unknown_atoms": str(observation),
            "payer_mean_unknown_after_delivery_atoms": str(observation - physical),
        },
        "finite_source_no_inflows_or_delivery": {
            "budget_atoms": str(1000 * ATOMS_PER_RLD),
            "approved_cohorts": approved,
            "unfunded_cohorts": denied,
            "source_remaining_atoms": str(source_remaining),
            "released_pending_atoms": str(approved * ATOMS_PER_RLD),
        },
        "post_issuance_fee_sensitivity": {
            "unit": "atomic RLD",
            "revenue_20": {k: str(v) for k, v in fees_20.items()},
            "operating_margin_20": {k: str(v) for k, v in margins_20.items()},
            "revenue_10": {k: str(v) for k, v in fees_10.items()},
            "operating_margin_10": {k: str(v) for k, v in margins_10.items()},
            "daily_break_even_by_role": by_role,
            "daily_break_even_for_all_roles_without_pooling": max(by_role.values()),
            "daily_break_even_if_operator_revenue_were_pooled": pooled_break_even,
            "archival_initial_reserve_atoms": str(reserve),
            "archival_funded_full_days_at_10": runway,
            "archival_reserve_atoms_after_last_full_day": str(
                reserve + runway * margins_10["archive"]
            ),
        },
    }


if __name__ == "__main__":
    print(json.dumps(scenario(), indent=2, sort_keys=True))
