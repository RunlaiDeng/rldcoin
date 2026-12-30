"""Independent bounded V5 state-opening audit, using only the Python standard library.

The reference must come from a trusted local replay. The trace alone has no
quorum signatures or work witness. This checker grants no ledger authority.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path

PROTOCOL = "RLD-PAYMENT-CTRL-5"
REWARD = 10**24
CAP = 4096 * 1_000_000 * REWARD
ZERO = bytes(32)
OPENINGS, ROW = 8 * 712, 468
PREFIX = OPENINGS + 7 * ROW
LIMIT = 4 << 20
NAMES = ("outputs", "services", "counters")
COLLECTIONS = ("fee_policies outputs grants segments controllers births coupon_uses families "
               "decisions redemptions services covers mints applied incidents funding resolutions counters").split()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).digest()


def fields(obj, names):
    require(type(obj) is dict and set(obj) == set(names.split()), "unexpected JSON fields")


def integer(n, limit=2**64 - 1):
    require(type(n) is int and 0 <= n <= limit, "integer bounds")
    return n


def array(obj, count):
    require(type(obj) is list and len(obj) == count, "array shape")
    return obj


def ident(text):
    require(type(text) is str and len(text) == 64, "identifier shape")
    raw = bytes.fromhex(text)
    require(raw.hex() == text, "noncanonical identifier")
    return raw


def unique(items):
    obj = dict(items)
    require(len(obj) == len(items), "duplicate JSON member")
    return obj


def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def head(major, n):
    tag = major << 5
    if n < 24:
        return bytes([tag | n])
    width = next(w for w in (1, 2, 4, 8) if n < 1 << (8 * w))
    return bytes([tag | (23 + width.bit_length())]) + n.to_bytes(width, "big")


def cbor(value):
    if type(value) is int:
        integer(value, CAP)
        if value >= 2**64:
            return b"\xc2" + cbor(value.to_bytes((value.bit_length() + 7) // 8, "big"))
        return head(0, value)
    if type(value) is bytes:
        return head(2, len(value)) + value
    if type(value) is str:
        data = value.encode("ascii")
        return head(3, len(data)) + data
    require(type(value) in (list, tuple), "unsupported CBOR value")
    return head(4, len(value)) + b"".join(map(cbor, value))


def decode(raw):
    """The record subset uses arrays, ASCII, bytes and canonical nonnegative amounts."""
    pos = 0

    def take(size):
        nonlocal pos
        end = pos + size
        require(end <= len(raw), "truncated CBOR")
        pos, start = end, pos
        return raw[start:end]

    def item(depth):
        require(depth <= 8, "nested CBOR")
        major, n = divmod(take(1)[0], 32)
        require(n < 28, "indefinite CBOR")
        if n >= 24:
            n = int.from_bytes(take(1 << (n - 24)), "big")
        if major == 0:
            return n
        if major == 2:
            return take(n)
        if major == 3:
            return take(n).decode("ascii")
        if major == 4:
            require(n <= 64, "record array limit")
            return [item(depth + 1) for _ in range(n)]
        require(major == 6 and n == 2, "unknown CBOR type")
        data = item(depth + 1)
        require(type(data) is bytes and 8 < len(data) <= 16 and data[0], "bignum encoding")
        return integer(int.from_bytes(data, "big"), CAP)

    result = item(0)
    require(pos == len(raw) and cbor(result) == raw, "noncanonical record")
    return result


def tagged(tag, currency, *values):
    return digest(cbor([tag, PROTOCOL, currency, *values]))


def check_prefix(prefix):
    require(len(prefix) == PREFIX, "trace prefix size")
    rows = [prefix[i:i + ROW] for i in range(OPENINGS, PREFIX, ROW)]
    ids = [r[256:288] for r in rows]
    cross = (ZERO, ZERO, ZERO, ids[5], ids[3], ids[2], ids[3])
    require(rows[0][32:64] != rows[5][32:64] and len(set(ids)) == 7, "distinct histories")
    for i, row in enumerate(rows):
        c, domain, parent, old, new, batch, cfg, material, checkpoint = (
            row[j:j + 32] for j in range(0, 288, 32))
        height = int.from_bytes(row[288:292], "big")
        first = rows[0 if i < 5 else 5]
        require(height == (i + 1 if i < 5 else i - 4) and c == rows[0][:32]
                and domain == first[32:64] and cfg == first[192:224], "sequence or domain")
        if height > 1:
            require(parent == ids[i-1] and old == rows[i-1][128:160], "broken state chain")
        expected = tagged("RLD-CHECKPOINT", c, "RLD-NATIVE-RELATION-1", c, domain, height,
                          parent, old, new, batch, cfg, material)
        require(checkpoint == expected, "checkpoint ID")
        require(row[372:404] == cross[i] and row[404:] == (rows[3][404:] if i in (3, 4, 6)
                                                          else ZERO * 2), "cross-domain reference")
    require(all(any(rows[3][offset:offset + 32]) for offset in (404, 436)), "controller binding")
    # Eight epoch-zero authorization paths, with a controller key between S5 and D1.
    roots, validators, seen = {}, {}, set()
    for i in range(8):
        p = prefix[712*i:712*(i+1)]
        row = rows[min(i, 4) if i < 6 else i - 1]
        c, domain, validator = p[:32], p[32:64], p[96:128]
        pool, slot = int(i == 5), i if i < 5 else max(0, i - 6)
        require(p[:96] == row[:64] + row[192:224]
                and p[128:136] == pool.to_bytes(4, "big") + slot.to_bytes(4, "big"), "key position")
        commitment = p[136:168]
        require(any(validator) and any(commitment) and commitment not in seen, "invalid voter key")
        seen.add(commitment)
        key = "RLD-CONTROLLER-KEY" if pool else "RLD-NATIVE-KEY"
        node = tagged(key, c, domain, validator, 0, slot, commitment)
        for level in range(16):
            sibling = p[200+32*level:232+32*level]
            pair = (sibling, node) if (slot >> level) & 1 else (node, sibling)
            node = tagged("RLD-KEY-NODE", c, *pair)
        require(node == p[168:200] == roots.setdefault((domain, pool), node)
                and validator == validators.setdefault(domain, validator), "voter inclusion")
    return rows


def top_keys(c, domain):
    return {name: tagged("RLD-COLLECTION", c, domain, name) for name in COLLECTIONS}


def geometry(keys, index):
    """Derive the compressed path directly from the full sorted key space."""
    left, right = 0, len(keys)
    while right - left > 1:
        first, last = (int.from_bytes(k, "big") for k in (keys[left], keys[right-1]))
        depth = 256 - (first ^ last).bit_length()
        require(depth < 256, "duplicate map key")
        bit = 1 << (255 - depth)
        split = next(j for j in range(left, right) if int.from_bytes(keys[j], "big") & bit)
        prefix = (first & -(bit << 1)).to_bytes(32, "big")
        if index < split:
            yield depth, prefix, False, split, right
            right = split
        else:
            yield depth, prefix, True, left, split
            left = split


def inclusion(c, tag, proof, keys, index, value, known):
    fields(proof, "entry path")
    fields(proof["entry"], "key value")
    key = keys[index]
    require(ident(proof["entry"]["key"]) == key and ident(proof["entry"]["value"]) == value,
            "wrong map entry")
    path = proof["path"]
    fields(path, "index count siblings depths counts")
    require(integer(path["index"]) == index and integer(path["count"]) == len(keys), "map index/count")
    steps = list(geometry(keys, index))
    require(len(steps) <= 64, "map path length")
    for name in ("siblings", "depths", "counts"):
        array(path[name], len(steps))
    node = tagged("RLD-MAP-LEAF", c, tag, [key, value])
    count, rank = 1, 0
    lo, hi = index, index + 1

    def bind(a, b, h):
        require(known.setdefault((a, b), h) == h, "inconsistent subtree")

    bind(lo, hi, node)
    for j in reversed(range(len(steps))):
        depth, prefix, right, a, b = steps[j]
        sibling = ident(path["siblings"][j])
        side = integer(path["counts"][j])
        require(integer(path["depths"][j], 255) == depth and side == b - a, "branch shape/count")
        bind(a, b, sibling)
        if right:
            pair = sibling, side, node, count
            lo, rank = a, rank + side
        else:
            pair = node, count, sibling, side
            hi = b
        node = tagged("RLD-MAP-PREFIX-NODE-1", c, tag, depth, prefix, *pair)
        bind(lo, hi, node)
        count += side
    require(count == len(keys) and rank == index, "map rank")
    return tagged("RLD-MAP-PREFIX-ROOT-1", c, tag, count, node)


def owner(value):
    threshold, keys = array(value, 2)
    require(type(keys) is list and 0 < integer(threshold) <= len(keys) <= 16
            and all(type(k) is bytes and len(k) == 32 for k in keys)
            and keys == sorted(set(keys)), "owner policy")


def amount(parts):
    require(type(parts) is list and 1 <= len(parts) <= 64, "components")
    previous, total = b"", 0
    for part in parts:
        cover, quantity = array(part, 2)
        require(type(cover) is bytes and len(cover) == 32 and cover > previous
                and integer(quantity, CAP) > 0, "component order or amount")
        previous, total = cover, integer(total + quantity, CAP)
    return total


def record(raw, name, c, domain, cfg, height, number):
    require(type(raw) is list and 0 < len(raw) <= 16384, "opening length")
    data = bytes(integer(x, 255) for x in raw)
    tag, size = {"outputs": ("RLD-OUTPUT", 4), "services": ("RLD-SERVICE", 11),
                 "counters": ("RLD-COUNTERS", 6)}[name]
    body = array(decode(data), size + 3)
    require(body[:3] == [tag, PROTOCOL, c], "opening type/currency")
    values = body[3:]
    if name == "counters":
        sequence, pool, minted, retired, pace, configuration = values
        expected = [1800000000, 1800000000, 1, 1, ZERO] if number < 5 else [0, 0, 0, 1, ZERO]
        require(sequence == height and pool == int(number in (3, 4)) and configuration == cfg
                and retired == 0 and pace == expected, "unexpected counters or mint pace")
        return ZERO, digest(data), integer(minted, CAP), values
    key = values[0]
    require(type(key) is bytes and len(key) == 32 and any(key), "bad record key")
    owner(values[1])
    if name == "outputs":
        require(values[2] == domain, "wrong output home")
        total = amount(values[3])
    else:
        _, _, beneficiary, family, balance, capacity, reserved, payer, custodians, horizon, fee = values
        owner(payer)
        owner(custodians)
        require(all(type(item) is bytes and len(item) == 32 for item in (beneficiary, family, fee))
                and any(beneficiary) and any(fee) and integer(capacity) == integer(reserved) == 1
                and integer(horizon) == (50 if any(family) else 100), "service bounds")
        total = amount(balance)
    return key, digest(data), total, values


def check_state(state, row, i, *, require_empty_top):
    fields(state, "currency domain configuration sequence root sets")
    c, domain, cfg, root = (ident(state[name]) for name in ("currency", "domain", "configuration", "root"))
    height = integer(state["sequence"])
    require(c + domain == row[:64] and root == row[128:160] and cfg == row[192:224]
            and height == int.from_bytes(row[288:292], "big"), "opening differs from checkpoint")
    tags = top_keys(c, domain)
    tops = sorted(tags.values())
    top = domain.hex() + "/state"
    top_nodes, balances, missing = {}, {}, []
    for name, group in zip(NAMES, array(state["sets"], 3), strict=True):
        expected_count = {"outputs": (1, 1, 1, 3, 3, 0, 2), "services": (0, 1, 2, 3, 3, 0, 0),
                          "counters": (1,) * 7}[name][i]
        fields(group, "name records empty_top" if require_empty_top and not expected_count else "name records")
        require(group["name"] == name, "collection order")
        items = []
        for item in array(group["records"], expected_count):
            fields(item, "raw proof")
            fields(item["proof"], "collection entry top")
            require(item["proof"]["collection"] == name, "wrong collection")
            items.append(record(item["raw"], name, c, domain, cfg, height, i))
        keys = [x[0] for x in items]
        require(keys == sorted(set(keys)), "unsorted or duplicate records")
        tag = domain.hex() + "/" + name
        rank = tops.index(tags[name])
        table_nodes = {}
        for index, (_, value, _, _) in enumerate(items):
            proof = group["records"][index]["proof"]
            subroot = inclusion(c, tag, proof["entry"], keys, index, value, table_nodes)
            require(inclusion(c, top, proof["top"], tops, rank, subroot, top_nodes) == root,
                    "state root mismatch")
        if not items:
            empty = tagged("RLD-MAP-PREFIX-EMPTY-1", c, tag)
            empty_root = tagged("RLD-MAP-PREFIX-ROOT-1", c, tag, 0, empty)
            if require_empty_top:
                require(inclusion(c, top, group["empty_top"], tops, rank, empty_root, top_nodes) == root,
                        "empty table state root mismatch")
            else:
                # Legacy exports disclose an empty set only when a different
                # top path happens to expose the corresponding singleton.
                missing.append((rank, tagged("RLD-MAP-LEAF", c, top, [tags[name], empty_root])))
        balances[name] = {k: (n, value) for k, _, n, value in items}
    unavailable = 0
    for rank, leaf in missing:
        if (rank, rank+1) in top_nodes:
            require(top_nodes[rank, rank+1] == leaf, "unexpected nonempty table")
        else:
            unavailable += 1
    return balances, unavailable


def economic(rows, states):
    """Specific public S1..S5 and D1..D2 research schedule, in integer atoms."""
    source, destination, c = rows[0][32:64], rows[5][32:64], rows[0][:32]
    expected_outputs = ([REWARD], [REWARD-5], [REWARD-10],
                        [1, 1, REWARD-100], [1, 1, REWARD-100], [], [1, 86])
    expected_services = ([], [5], [5, 5], [1, 5, 5], [1, 5, 5], [], [])
    for i, (state, row) in enumerate(zip(states, rows, strict=True)):
        outputs = sorted(x[0] for x in state["outputs"].values())
        services = sorted(x[0] for x in state["services"].values())
        require(outputs == expected_outputs[i] and services == expected_services[i], "unexpected allocations")
        minted = state["counters"][ZERO][0]
        held, released = 87 if i == 3 else 0, 87 if i in (4, 6) else 0
        totals = [minted, sum(outputs), sum(services), held, released]
        require(minted == (REWARD if i < 5 else 0)
                and totals == [int.from_bytes(row[pos:pos+16], "big") for pos in range(292, 372, 16)],
                "header/record amount mismatch")
        if i < 5:
            require(sum(totals[1:]) == minted, "source conservation")
        else:
            require(sum(outputs) == released, "destination conservation")
        if 0 < i < 5:
            require(all(state["services"].get(k) == v for k, v in states[i-1]["services"].items()),
                    "changed prior service")
    require(states[3]["outputs"] == states[4]["outputs"], "changed source after release")
    mint = next(iter(states[0]["outputs"].values()))[1]
    payer, cover = mint[1], mint[3][0][0]
    for state in states[:5]:
        for quantity, output in state["outputs"].values():
            require(output[3] == [[cover, quantity]] and (quantity == 1 or output[1] == payer),
                    "unexpected source owner or cover")
        for quantity, service in state["services"].values():
            require(service[4] == [[cover, quantity]], "unexpected service cover")
    expanded = next(iter(states[6]["outputs"].values()))[1][3][0][0]
    require(expanded != cover and all(output[3] == [[expanded, quantity]]
                                      for quantity, output in states[6]["outputs"].values()),
            "unexpected destination cover")
    for nonce, beneficiary in ((65, source), (66, destination)):
        key = tagged("RLD-SERVICE-ID", c, source, bytes([nonce])*32, payer)
        group = states[nonce-64]["services"]
        require(key in group and group[key][0] == 5 and group[key][1][2] == beneficiary,
                "wrong sponsorship")
    credits = {n: key.hex() for key, (n, _) in states[6]["outputs"].items()}
    source_amount = sum(n for n, _ in states[4]["outputs"].values())
    reserved = sum(n for n, _ in states[4]["services"].values())
    require(source_amount + reserved + sum(credits) == REWARD, "global conservation")
    return dict(issued_atoms=str(REWARD), source_unspent_atoms=str(source_amount),
                source_service_atoms=str(reserved), destination_issued_atoms="0",
                destination_credit_atoms=str(sum(credits)), recipient_atoms="86",
                destination_fee_atoms="1", recipient_output=credits[86], destination_fee_output=credits[1])


def audit(data, reference=None, report=None, *, require_empty_top=False):
    require(PREFIX < len(data) <= LIMIT, "trace size")
    prefix = data[:PREFIX]
    if reference is not None:
        require(prefix == reference, "trace differs from independent signed replay")
    rows = check_prefix(prefix)
    snapshots = array(parse(data[PREFIX:]), 7)
    states, unproven = [], 0
    for i, (snapshot, row) in enumerate(zip(snapshots, rows, strict=True)):
        state, missing = check_state(snapshot, row, i, require_empty_top=require_empty_top)
        states.append(state)
        unproven += missing
    money = economic(rows, states)
    if report is not None:
        require(report["both_histories_replayed"] is True and report["ledger_authority"] is False
                and report["backend"] == "rld-v5-ml-dsa-65-import-replay-1"
                and report["succinct"] is False and report["amounts"] == money, "wrong reference amounts")
        first = tagged("RLD-OUTPUT-ID", rows[0][:32], ident(report["mint"]), 0)
        require(integer(report["mint_root"]) == integer(report["mint_slot"]) == 0
                and first in states[0]["outputs"], "wrong issuance reference")
        for field, raw in (("currency", rows[0][:32]), ("source_root", rows[4][128:160]),
                           ("destination_root", rows[6][128:160]), ("source_export", rows[4][256:288]),
                           ("reservation", rows[5][256:288]), ("destination_tip", rows[6][256:288]),
                           ("controller", rows[4][404:436])):
            require(ident(report[field]) == raw, "reference checkpoint mismatch")
    empty_count = sum(not state[name] for state in states for name in NAMES)
    return dict(trace_sha256=digest(data).hex(), matched_reference=reference is not None,
                matched_report=report is not None, headers=7, voter_paths=8,
                records={name: sum(len(s[name]) for s in states) for name in NAMES},
                checked_empty_top=empty_count if require_empty_top else 0,
                empty_tables_without_witness=unproven, amounts=money,
                signatures_and_work_require_replay=True, ledger_authority=False)


def read(path, maximum):
    require(path.is_file() and not path.is_symlink(), "expected regular file")
    with path.open("rb") as f:
        data = f.read(maximum + 1)
    require(0 < len(data) <= maximum, "file size")
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--reference", type=Path, help="independent 8972-byte signed replay export")
    parser.add_argument("--report", type=Path, help="independent verify_pair JSON result")
    parser.add_argument("--require-empty-top", action="store_true",
                        help="require all four empty collections to include top-level membership")
    args = parser.parse_args()
    try:
        result = audit(read(args.trace, LIMIT),
                       read(args.reference, PREFIX) if args.reference else None,
                       parse(read(args.report, 16384)) if args.report else None,
                       require_empty_top=args.require_empty_top)
    except (ValueError, KeyError, OSError, RecursionError) as error:
        parser.exit(1, f"state opening rejected: {error}\n")
    print(json.dumps(result, separators=(",", ":")))
