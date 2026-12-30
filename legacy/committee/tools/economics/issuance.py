"""Offline integer model of the v4 slot schedule. No network, wallet, proofs or actual work."""

import argparse
import json
from dataclasses import asdict, dataclass
from random import Random

ROOTS, SLOTS = 4096, 1_000_000
TOTAL = ROOTS * SLOTS
ATOMS = 10**24
REWARD = ATOMS
CAP = TOTAL * REWARD
MAX_MONETARY_FEE = REWARD // 1_000
YEAR = 365 * 86400
START = 1_800_000_000
WINDOW, TARGET, MAX_WEIGHT = 128, 256, 256
SCALE = 16  # integer sixteenths of an illustrative weight-one service unit
DEFAULT_EVENTS, DEFAULT_SEED = 100_000, 20261228
LIMIT = 2**64 - 1


def require(ok, message):
    if not ok:
        raise ValueError(message)


def monetary_terms():
    """Integer strings bound into cost plans and parallel ledgers before signing."""
    return {"atoms_per_rld": str(ATOMS), "reward_atoms": str(REWARD),
            "cap_atoms": str(CAP), "max_total_minima_atoms": str(MAX_MONETARY_FEE)}


def opens_at(root, slot, start=START):
    require(type(root) is int and 0 <= root < ROOTS and type(slot) is int
            and 0 <= slot < SLOTS, "slot bounds")
    at = start + slot * ROOTS + root
    require(type(start) is int and 0 <= start <= at <= LIMIT, "clock bounds")
    return at


def opened_by(utc, start=START):
    """Inclusive. An interval of N seconds ends at START + N - 1."""
    return min(TOTAL, max(0, utc - start + 1))


def money(slots):
    require(type(slots) is int and 0 <= slots <= TOTAL, "outside issuance budget")
    atoms = slots * REWARD
    whole, frac = divmod(atoms, ATOMS)
    return {"slots": slots, "atoms": str(atoms), "rld": f"{whole}.{frac:024}".rstrip("0").rstrip(".")}


def supply(opened, issued):
    """Partition the lifetime budget. Only unique settled slots count as issued."""
    require(type(opened) is int and type(issued) is int and 0 <= issued <= opened <= TOTAL,
            "invalid supply counts")
    return {"issued": money(issued), "open_unused": money(opened - issued),
            "unopened": money(TOTAL - opened)}


def schedule():
    last = opens_at(ROOTS - 1, SLOTS - 1)
    return {"year_seconds": YEAR, "last_offset_seconds": last - START,
            "genesis_issuance": money(0), "global_budget": money(TOTAL),
            "monetary_terms": monetary_terms(),
            "exclusive_horizons": [
                {"years": y, **money(opened_by(START + y * YEAR - 1)),
                 "slots_at_anniversary_inclusive": opened_by(START + y * YEAR)}
                for y in (1, 10, 40, 100, 130)]}


@dataclass
class Pace:
    since: int = 0
    last: int = 0
    count: int = 0
    weight: int = 1
    epoch: int = 0  # opaque identifier change only, never produces a challenge

    def effective(self, at):
        hours = min(8, max(at - self.last, 0) // 3600)
        return max(1, self.weight >> hours)

    def gate(self, at, release, voter_utc, epoch):
        if at > voter_utc:
            return "future_at_voter"
        if at < release:
            return "slot_not_open"
        if at < self.since:
            return "before_window"
        if self.last - at > 120:
            return "older_than_120s"
        if epoch != self.epoch:
            return "stale_window"
        return "time_and_window_only_ok"

    def advance(self, at):
        """Assume all external checks and the model's eligibility checks succeeded."""
        if not self.since:
            self.since = at
        self.weight = self.effective(at)
        self.last = max(self.last, at)
        self.count += 1
        if self.count == WINDOW:
            elapsed = min(TARGET * 2, max(TARGET // 2, self.last - self.since))
            rounded = (self.weight * TARGET + elapsed // 2) // elapsed
            self.weight = min(MAX_WEIGHT, max(1, rounded))
            self.count = 0
            self.since = self.last
            self.epoch += 1


def probes():
    fast, slow, nominal = Pace(), Pace(), Pace()
    fast_weights = []
    for i in range(WINDOW * 10):
        fast.advance(START + i)
        if fast.count == 0:
            fast_weights.append(fast.weight)
        if i < WINDOW:
            slow.advance(START + 4 * i)
            nominal.advance(START + 2 * i)
    example = Pace(since=START, last=START + 256, count=12, weight=4, epoch=1)
    cases = {}
    for name, stamp, release, now, epoch in [
        ("fast_miner", 257, 255, 256, 1), ("not_yet_open", 255, 256, 257, 1),
        ("at_release", 256, 256, 256, 1), ("lag_120s", 136, 130, 256, 1),
        ("lag_121s", 135, 130, 256, 1), ("stale_challenge", 256, 256, 256, 0)
    ]:
        cases[name] = example.gate(START + stamp, START + release, START + now, epoch)
    return {"first_window_weights": {"one_second": fast_weights[0], "two_seconds": nominal.weight,
                                     "four_seconds": slow.weight},
            "one_second_window_weights": fast_weights,
            "idle_effective_weights": {str(h): fast.effective(fast.last + h * 3600)
                                       for h in (0, 1, 2, 4, 7, 8, 12)},
            "clock_examples": cases,
            "open_slots_at_utc_offset_255_with_skew": {
                str(skew): opened_by(START + 255 + skew) for skew in (-1, 0, 1)}}


def simulate(events, rates, pause=None):
    """One opening per tick. Each domain holds disjoint roots congruent to its index."""
    domains = len(rates)
    require(type(events) is int and 1 <= events <= 1_000_000, "invalid event count")
    require(1 <= domains <= 16 and ROOTS % domains == 0, "domains must divide 4096 roots")
    require(all(type(r) is int and r >= 0 for r in rates), "invalid model capacities")
    if pause is not None:
        paused, begin, end = pause
        require(0 <= paused < domains and 0 < begin < end, "invalid pause")
    paces = [Pace() for _ in rates]
    credits = [0] * domains
    issued = [0] * domains
    seen = bytearray(events)
    peak, peak_backlog, total = 0, 0, 0
    restart = {}
    for tick in range(events):
        at = START + tick
        before = total
        for d, capacity in enumerate(rates):
            pace = paces[d]
            previous = issued[d]
            if pause and d == paused:
                if tick == begin:
                    restart["saved_pace"] = asdict(pace)
                    credits[d] = 0
                if begin <= tick < end:
                    continue
                if tick == end:
                    paces[d] = pace = Pace(**restart["saved_pace"])
                    restart["resumed_at_offset"] = tick
                    restart["first_effective_weight"] = pace.effective(at)
            # No speculative banking of capacity when the assigned frontier is closed.
            ordinal = d + issued[d] * domains
            if ordinal > tick:
                credits[d] = 0
                continue
            credits[d] += capacity
            while ordinal <= tick:
                cost = SCALE * pace.effective(at)
                if credits[d] < cost:
                    break
                slot, root = divmod(ordinal, ROOTS)
                require(root % domains == d and not seen[ordinal], "duplicate or misplaced slot")
                require(pace.gate(at, opens_at(root, slot), at, pace.epoch)
                        == "time_and_window_only_ok", "invalid schedule")
                seen[ordinal] = 1
                credits[d] -= cost
                issued[d] += 1
                total += 1
                pace.advance(at)
                ordinal += domains
            if ordinal > tick:
                credits[d] = 0
            if pause and d == paused and tick >= end:
                if tick == end:
                    restart["first_tick_accepted"] = issued[d] - previous
                if ordinal > tick and "caught_up_offset" not in restart:
                    restart["caught_up_offset"] = tick
        require(total <= opened_by(at), "issuance before availability")
        peak = max(peak, total - before)
        peak_backlog = max(peak_backlog, tick + 1 - total)
    require(total == sum(issued) == sum(seen) and total * REWARD <= CAP,
            "issuance accounting mismatch")
    return {**supply(events, total), "rates_in_sixteenths": list(rates),
            "by_domain": issued, "last_stored_weights": [p.weight for p in paces],
            "window_changes": [p.epoch for p in paces], "end_backlog": events - total,
            "peak_backlog": peak_backlog, "peak_acceptances_in_one_tick": peak,
            "pause_domain_start_end": list(pause) if pause else None, "restart": restart}


def allocation(events, shares, seed):
    """Exogenous weighted lottery. No actual work measurement or on-chain attribution."""
    require(events > 0 and shares and all(type(v) is int and v > 0 for v in shares),
            "invalid allocation")
    rng = Random(seed)
    counts, mass = [0] * len(shares), sum(shares)
    for _ in range(events):
        choice = rng.randrange(mass)
        for i, size in enumerate(shares):
            if choice < size:
                counts[i] += 1
                break
            choice -= size
    require(sum(counts) == events, "allocation mismatch")
    return {"assumed_shares": list(shares), "counts": counts, "awards_atoms": [
                str(n * REWARD) for n in counts], "largest_bps": 10000 * max(counts) // events,
            "hhi_floor": 10000 * sum(n*n for n in counts) // (events * events)}


def report(events=DEFAULT_EVENTS, seed=DEFAULT_SEED):
    require(type(seed) is int and 0 <= seed <= LIMIT, "invalid seed")
    rates = {"low": (1,), "one_domain": (16,), "high": (8192,),
             "four_balanced": (4, 4, 4, 4), "four_uneven": (1, 5, 5, 5),
             "four_one_offline": (0, 5, 5, 6)}
    runs = {name: simulate(events, speed) for name, speed in rates.items()}
    runs["high_with_outage"] = simulate(events, (8192,), (0, 2048, 2048 + 8 * 3600))
    population = runs["high"]["issued"]["slots"]
    return {"scope": "SYNTHETIC_ACCOUNTING_ONLY", "acceptance": "NOT_ASSESSED",
            "events_per_scenario": events, "seed": seed, "schedule": schedule(),
            "boundaries": probes(), "scenarios": runs,
            "allocation_on_high_scenario": {
                "equal": allocation(population, (1, 1, 1, 1), seed),
                "unequal": allocation(population, (9, 1, 1, 1), seed)}}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--events", type=int, default=DEFAULT_EVENTS,
                     help="opening ticks per scenario, between 1 and 1000000")
    cli.add_argument("--seed", type=int, default=DEFAULT_SEED, help="seed for allocation only")
    args = cli.parse_args()
    try:
        print(json.dumps(report(args.events, args.seed), sort_keys=True, indent=2))
    except ValueError as problem:
        cli.error(str(problem))
