"""Independent, offline review of a research handoff. Never signs or votes on chain."""
import hashlib
import json
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from economy import ACCOUNTS, FEES, SUPPLY, simulate
from native import OWNERS, check_draft, check_link

BOARDS = ("operators", "reviewers")
SIDES = ("outgoing", "incoming")
EVIDENCE = ("costs", "mandate", "funds", "succession")
DAY = 86400
NOTICE = 7 * DAY
LIFETIME = 30 * DAY
MAX_FILE = 16 << 20
BINDING = Path(__file__).resolve().parents[2] / "spec" / "EXECUTABLE_PROFILE.json"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def fields(obj, names, label):
    require(type(obj) is dict and set(obj) == set(names), f"invalid {label} fields")


def uint(x):
    require(type(x) is int and 0 <= x < 2**64, "expected unsigned integer")
    return x


def identifier(x):
    require(type(x) is str and re.fullmatch(r"[0-9a-f]{64}", x) and x != "0" * 64,
            "expected a nonzero lowercase ID")
    return x


def raw(path):
    with path.open("rb") as f:
        data = f.read(MAX_FILE + 1)
    require(0 < len(data) <= MAX_FILE, f"invalid file size: {path.name}")
    return data


def load(path):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON key")
        return obj

    def reject(_):
        raise ValueError("only integer JSON numbers are supported")

    return json.loads(raw(path).decode("utf-8"), object_pairs_hook=unique,
                      parse_float=reject, parse_constant=reject)


def digest(obj):
    # Protocol of this offline log only. Native IDs use CBOR in native.py.
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def board_members(boards):
    fields(boards, BOARDS, "councils")
    members = {}
    for role in BOARDS:
        group = boards[role]
        require(type(group) is dict and len(group) == 4, f"{role} needs four controllers")
        for name, key in group.items():
            require(re.fullmatch("[a-z][a-z0-9-]{0,47}", name) and name not in members,
                    "controller repeated or invalid")
            require(type(key) is str and re.fullmatch("[0-9a-f]{3904}", key)
                    and int(key, 16) != 0, "invalid ML-DSA-65 public key")
            MLDSA65PublicKey.from_public_bytes(bytes.fromhex(key))
            members[name] = (role, key)
    require(len({key for _, key in members.values()}) == 8, "shared governance key")
    return members


def validate_transition(current, head, proposal):
    fields(current, ("format", "currency", "genesis", "domain", "generation", "epoch",
                     "checkpoint", "mandate", "councils"), "governance head")
    require(current["format"] == "rld-councils-v1" and digest(current) == identifier(head),
            "untrusted governance head")
    for name in ("currency", "genesis", "domain", "checkpoint", "mandate"):
        identifier(current[name])
    require(uint(current["generation"]) < 2**64 - 1, "generation exhausted")
    fields(proposal, ("format", "parent", "published_at", "target_epoch", "configuration", "successors",
                      "validators", "fee_policy", "shares_bps", "budget", "evidence"), "proposal")
    require(proposal["format"] == "rld-continuity-v1" and proposal["parent"] == head,
            "wrong rule version or predecessor")
    require(uint(proposal["target_epoch"]) > uint(current["epoch"]), "stale epoch")
    uint(proposal["published_at"])
    identifier(proposal["configuration"])
    old = board_members(current["councils"])
    new = board_members(proposal["successors"])
    for role in BOARDS:
        require(set(proposal["successors"][role]) - old.keys(), f"no new {role} controller")
    for name in old.keys() & new.keys():
        require(old[name][0] == new[name][0], "controller changed roles in one transition")
    by_key = {key: name for name, (_, key) in old.items()}
    for name, (_, key) in new.items():
        require(by_key.get(key, name) == name, "relabelled controller key")
    validators = proposal["validators"]
    require(type(validators) is list and len(validators) == 4
            and [identifier(k) for k in validators] == sorted(set(validators)),
            "expected four distinct sorted validator identities")
    fields(proposal["evidence"], EVIDENCE, "evidence")
    require(len({identifier(v) for v in proposal["evidence"].values()}) == len(EVIDENCE),
            "evidence must be distinct")


def review_budget(proposal):
    """Conservative, one-year mandate. The first quarter must work with no receipts."""
    fees = proposal["fee_policy"]
    fields(fees, (*OWNERS, *FEES), "FeePolicy")
    used = set(proposal["validators"])
    for role in OWNERS:
        owner = fees[role]
        fields(owner, ("keys", "threshold"), role)
        keys = owner["keys"]
        require(type(keys) is list and 3 <= len(keys) <= 16
                and [identifier(k) for k in keys] == sorted(set(keys))
                and not used.intersection(keys), "fee owners need separate sorted keys")
        require(len(keys) // 2 < uint(owner["threshold"]) < len(keys),
                "require a majority with one absent signer tolerated")
        used.update(keys)
    policy = {"shares_bps": proposal["shares_bps"]}
    for name in FEES:
        value = fees[name]
        require(type(value) is str and re.fullmatch("[1-9][0-9]{0,21}", value),
                "native fee requires a positive decimal string")
        policy[name] = int(value)
    budget = proposal["budget"]
    fields(budget, ("opening", "existing_locked", "available_supply", "phases"), "annual budget")
    require(type(budget["phases"]) is list and 1 <= len(budget["phases"]) <= 12
            and all(type(p) is dict for p in budget["phases"])
            and sum(uint(p.get("periods")) for p in budget["phases"]) == 12,
            "governance budget must cover twelve months")
    report = simulate(policy, budget)
    require(all(policy["shares_bps"].values()), "each account needs a share")
    require(all(all(row["costs"].values()) for row in report["periods"]),
            "each account must price its monthly obligations")
    require(report["first_shortfall_period"] is None, "unfunded annual budget")
    for k in ACCOUNTS:
        reserve = sum(row["costs"][k] for row in report["periods"][:3])
        require(report["opening"][k] >= reserve, f"{k} lacks three months of runway")
        require(report["closing"][k] >= report["opening"][k],
                f"{k} would consume opening reserves during normal operations")
    # No transfers, fees, new archive locks or donations during a lost quarter.
    # Existing obligations and growth continue on their original calendar.
    phases = [dict(periods=1, transactions=0, funding=dict.fromkeys(ACCOUNTS, 0),
                   pledged_bps=0, costs=row["costs"], archive_growth=0)
              for row in report["periods"][:3]]
    skip = 3
    for phase in budget["phases"]:
        offset = min(skip, phase["periods"])
        skip -= offset
        if offset < phase["periods"]:
            costs = phase["costs"].copy()
            costs["archives"] += offset * phase["archive_growth"]
            phases.append(dict(phase, periods=phase["periods"] - offset, costs=costs))
    stress = simulate(policy, dict(budget, phases=phases))
    require(stress["first_shortfall_period"] is None, "unfunded after a lost quarter")
    summary = {k: v for k, v in report.items() if k != "periods"}
    summary["lost_quarter_closing"] = stress["closing"]
    return summary


def inspect(current, head, proposal, evidence_dir):
    validate_transition(current, head, proposal)
    for name, wanted in proposal["evidence"].items():
        require(hashlib.sha256(raw(evidence_dir / name)).hexdigest() == wanted,
                f"{name} evidence changed")
    return review_budget(proposal)


def message(proposal, side, role):
    # Use separate statements even when some seats survive a rotation.
    return f"RLD-CONTINUITY-V1/{side}/{role}/{digest(proposal)}".encode("ascii")


def approvals(current, proposal, votes):
    fields(votes, SIDES, "votes")
    for side, boards in zip(SIDES, [current["councils"], proposal["successors"]]):
        fields(votes[side], BOARDS, side)
        for role in BOARDS:
            signed = votes[side][role]
            group = boards[role]
            require(type(signed) is dict and 3 <= len(signed) <= 4 and signed.keys() <= group.keys(),
                    f"{side} {role} requires three distinct approvals")
            statement = message(proposal, side, role)
            for name, signature in signed.items():
                require(type(signature) is str and re.fullmatch("[0-9a-f]{6618}", signature),
                        "invalid signature format")
                key = MLDSA65PublicKey.from_public_bytes(bytes.fromhex(group[name]))
                try:
                    key.verify(bytes.fromhex(signature), statement)
                except InvalidSignature as exc:
                    raise ValueError(f"invalid {side} {role} signature") from exc


def replay_supply(current, replay, checkpoint):
    require(type(replay) is dict and replay.get("format") == "RLD-V5-LOCAL-LEDGER-REPLAY-1"
            and replay.get("network") == "research" and replay.get("succinct") is False
            and replay.get("checkpoint") == identifier(checkpoint)
            and replay.get("source_digest") == load(BINDING)["source_digest"]
            and all(replay.get(k) == current[k] for k in ("currency", "genesis", "domain")),
            "check the independent research replay and checkpoint")
    for k in ("state_root", "configuration"):
        identifier(replay.get(k))
    for k in ("issued_atomic", "retired_atomic"):
        value = replay.get(k)
        require(type(value) is str and re.fullmatch("0|[1-9][0-9]{0,33}", value),
                "invalid replay amount")
    retired, issued = int(replay["retired_atomic"]), int(replay["issued_atomic"])
    require(0 <= retired <= issued <= SUPPLY, "invalid issuance")
    uint(replay.get("outputs"))
    uint(replay.get("mint_records"))
    return issued - retired


def publication_window(proposal, first_seen):
    start = uint(proposal["published_at"])
    earliest = uint(first_seen) + NOTICE
    end = start + LIFETIME
    require(first_seen >= start and earliest < end, "insufficient or invalid public notice")
    return earliest, end


def preflight(current, head, proposal, evidence, notice, votes, draft, before, checkpoint, now):
    budget = inspect(current, head, proposal, evidence)
    fields(notice, ("proposal", "first_seen"), "local publication receipt")
    require(notice["proposal"] == digest(proposal), "proposal has changed since publication")
    earliest, end = publication_window(proposal, notice["first_seen"])
    require(earliest <= uint(now) < end, "review period incomplete or expired")
    approvals(current, proposal, votes)
    supply = replay_supply(current, before, checkpoint)
    require(budget["available_supply"] <= supply, "budget exceeds issued less retired")
    result = check_draft(draft, before, proposal["fee_policy"], proposal["validators"])
    require(result["next_epoch"] == proposal["target_epoch"]
            and result["previous_configuration"] == proposal["configuration"],
            "approval refers to a different committee")
    return dict(format="rld-preflight-v1", checked_at=now, proposal=digest(proposal),
                parent=head, checkpoint=checkpoint, draft=digest(draft), votes=digest(votes),
                notice=digest(notice), before=digest(before), **result)


def successor(current, proposal, receipt, after, checkpoint, before, tip):
    """Call only after recomputing a locally pinned preflight receipt."""
    replay_supply(current, after, checkpoint)
    require(checkpoint != receipt["checkpoint"]
            and after["configuration"] == receipt["next_configuration"]
            and uint(after.get("epoch")) == receipt["next_epoch"]
            and uint(after.get("height")) == receipt["handoff_height"]
            and uint(after.get("remaining_keys")) == 65536,
            "replay the exact committed handoff")
    check_link(tip, before, after)
    for k in ("issued_atomic", "retired_atomic", "outputs", "mint_records"):
        require(type(before.get(k)) is type(after.get(k)) and before[k] == after[k],
                f"unexpected change to {k} during handoff")
    return {**current, "generation": current["generation"] + 1, "epoch": receipt["next_epoch"],
            "checkpoint": checkpoint, "mandate": digest(proposal), "councils": proposal["successors"]}
