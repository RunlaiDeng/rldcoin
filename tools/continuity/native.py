"""Read-only comparison of a research handoff with a trusted native replay.

Only Currency and Configuration identifiers are reproduced here. The native
CLI still verifies the executable, ledger, inventories and both quorums.
"""
import hashlib
import re

PROTOCOL = "RLD-PAYMENT-CTRL-5"
BACKEND = "rld-v5-ml-dsa-65-segmented-replay-1"
KEY_COUNT = 65_536
MAX_HEIGHT = (1 << 64) - 1
ATOMS = 10**24
SUPPLY = 4096 * 1_000_000 * ATOMS
LIMITS = dict(inputs=64, outputs=64, components=64, families=4096,
              controllers=4096, capsule_bytes=16 << 20, receipt_bytes=1 << 20, objects=4096)
PROFILES = ("initial_anchor", "succession", "signature_profile", "custody_profile")
OWNERS = ("service_owner", "archive_owner", "archive_custodians")
FEES = ("minimum_service", "minimum_archive", "minimum_work_author")


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _fields(obj, *names):
    _require(type(obj) is dict and obj.keys() == set(names), f"expected fields {names}")


def _uint(n, minimum=0, maximum=MAX_HEIGHT):
    _require(type(n) is int and minimum <= n <= maximum, "integer outside native range")
    return n


def _id(value):
    _require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
             and value != "0" * 64, "expected a nonzero lowercase native ID")
    return bytes.fromhex(value)


def _ids(values, sizes):
    _require(type(values) is list and len(values) in sizes, "incorrect identity count")
    decoded = [_id(item) for item in values]
    _require(decoded == sorted(set(decoded)), "expected unique sorted identities")
    return decoded


# Fixed-order record arrays, byte-string IDs and positive amounts only.
# Follow crates/protocol/src/{codec,model}.rs, including Amount above u64.
def _head(major, n):
    if n < 24:
        return bytes([major + n])
    for marker, size in enumerate((1, 2, 4, 8), 24):
        if n < 1 << (size * 8):
            return bytes([major + marker]) + n.to_bytes(size, "big")
    raise ValueError("oversize CBOR argument")


def _cbor(item):
    if type(item) is int:
        if item > MAX_HEIGHT:
            return b"\xc2" + _cbor(item.to_bytes((item.bit_length() + 7) // 8, "big"))
        return _head(0, item)
    if type(item) is bytes:
        return _head(0x40, len(item)) + item
    if type(item) is str:
        return _head(0x60, len(item)) + item.encode("ascii")
    return _head(0x80, len(item)) + b"".join(map(_cbor, item))


def _limits(limits):
    _fields(limits, *LIMITS)
    return [_uint(limits[k], 1, limit) for k, limit in LIMITS.items()]


def _owner(owner):
    _fields(owner, "threshold", "keys")
    keys = _ids(owner["keys"], range(1, 17))
    return [_uint(owner["threshold"], 1, len(keys)), keys]


def _policy(policy):
    _fields(policy, *OWNERS, *FEES)
    fields = [_owner(policy[k]) for k in OWNERS]
    for k in FEES:
        value = policy[k]
        _require(type(value) is str and re.fullmatch("[1-9][0-9]{0,33}", value)
                 and int(value) <= SUPPLY, f"invalid native amount {k}")
        fields.append(int(value))
    return fields


def currency_id(c):
    """Currency::id hashes a nested record, unlike codec::tagged."""
    _fields(c, "bootstrap", "roots", "slots", "reward", "atoms", "cap", "proof",
            "limits", "succession", "work_profile", "encoding", "bootstrap_validators",
            "network", "issuance_start")
    proof = c["proof"]
    images = ("native_image", "controller_image", "control_root", "verifier_parameters")
    _fields(proof, *images, "backend")
    _require(c["network"] == "research" and proof["backend"] == BACKEND
             and c["encoding"] == "RLD-CBOR-5", "unsupported currency profile")
    _require(_uint(c["roots"]) == 4096 and _uint(c["slots"]) == 1_000_000
             and c["reward"] == c["atoms"] == str(ATOMS) and c["cap"] == str(SUPPLY),
             "unexpected native supply parameters")
    fields = [_id(c["bootstrap"]), c["roots"], c["slots"], ATOMS, ATOMS, SUPPLY,
              [*(_id(proof[k]) for k in images), BACKEND], _limits(c["limits"]),
              _id(c["succession"]), _id(c["work_profile"]), c["encoding"],
              _ids(c["bootstrap_validators"], (1, 4)), c["network"],
              _uint(c["issuance_start"], 1_767_225_600, 253_402_300_799)]
    return hashlib.sha256(_cbor(["RLD-CURRENCY", PROTOCOL, fields])).hexdigest()


def configuration_id(cfg):
    """Hash the exact flattened codec::tagged record, including the currency twice."""
    _fields(cfg, "currency", "domain", "epoch", "first_sequence", "pool_epoch",
            "validators", *PROFILES, "limits", "fee_policy")
    currency = _id(cfg["currency"])
    epoch = _uint(cfg["epoch"])
    first = _uint(cfg["first_sequence"], epoch + 1)
    _require(_uint(cfg["pool_epoch"]) == epoch and (epoch or first == 1), "epoch mismatch")
    roster = cfg["validators"]
    _require(type(roster) is list and len(roster) in (1, 4), "invalid committee size")
    entries = []
    for member in roster:
        _fields(member, "identity", "native_root", "controller_root")
        _require(member["native_root"] != member["controller_root"], "identical key roots")
        entries.append([_id(member[k]) for k in ("identity", "native_root", "controller_root")])
    _ids([v["identity"] for v in roster], (1, 4))
    fields = ["RLD-CONFIG", PROTOCOL, currency, currency, _id(cfg["domain"]), epoch,
              first, epoch, entries, *(_id(cfg[k]) for k in PROFILES),
              _limits(cfg["limits"]), _policy(cfg["fee_policy"])]
    return hashlib.sha256(_cbor(fields)).hexdigest()


def check_draft(draft, replay, fee_policy, validators):
    """Compare a draft with verify_ledger output and the approved successor policy."""
    _fields(draft, "currency", "previous", "prestate", "next")
    _require(type(replay) is dict and replay.get("format") == "RLD-V5-LOCAL-LEDGER-REPLAY-1"
             and replay.get("network") == "research" and replay.get("succinct") is False,
             "expected a research full replay")
    c, old, new = draft["currency"], draft["previous"], draft["next"]
    currency = currency_id(c)
    previous, successor = configuration_id(old), configuration_id(new)
    _require(replay.get("configuration") == previous, "previous configuration mismatch")
    _require(replay.get("currency") == old["currency"] == currency
             and replay.get("domain") == old["domain"] == c["bootstrap"]
             and c["limits"] == old["limits"] and c["succession"] == old["succession"],
             "currency or domain mismatch")
    _require(_id(draft["prestate"]) == _id(replay.get("state_root")), "stale prestate")
    for field in ("currency", "domain", "limits", *PROFILES):
        _require(old[field] == new[field], f"changed immutable field {field}")
    epoch = _uint(replay.get("epoch"))
    height = _uint(replay.get("height"), old["first_sequence"] - 1, MAX_HEIGHT - 2)
    remaining = _uint(replay.get("remaining_keys"), 1, KEY_COUNT)
    _require(remaining == KEY_COUNT - (height + 1 - old["first_sequence"]),
             "inconsistent remaining signing positions")
    _require(old["epoch"] == epoch and new["epoch"] == epoch + 1
             and new["first_sequence"] == height + 2, "incorrect handoff position")
    _ids(validators, (4,))
    _require(validators == [v["identity"] for v in new["validators"]], "committee mismatch")
    _require(_policy(fee_policy) == _policy(new["fee_policy"]), "fee policy mismatch")
    return dict(previous_configuration=previous, next_configuration=successor,
                handoff_height=height + 1, first_sequence=height + 2,
                next_epoch=epoch + 1, remaining_keys=remaining)


def check_link(tip, before, after):
    """Check the Certified header of the same tip.cbor used for the after replay.

    Its first seven fields come from independently pinned replay reports.
    Leave verification of the rest of the certificate to verify_ledger.
    """
    currency = _id(before["currency"])
    known = ["RLD-NATIVE-RELATION-1", currency, _id(before["domain"]),
             _uint(after["height"]), _id(before["checkpoint"]),
             _id(before["state_root"]), _id(after["state_root"])]
    # Certified[4] starts with Checkpoint[10]. Its last three fields are
    # fixed 32-byte IDs (batch, authorizing configuration, material root).
    start = 2 + sum(len(_cbor(value)) for value in known)
    size = len(_cbor(bytes(32)))
    end = start + 3 * size
    _require(len(tip) > end, "incomplete certified header")
    header = [*known, tip[start + 2:start + size], _id(before["configuration"]),
              tip[end - 32:end]]
    _require(tip[:end] == _head(0x80, 4) + _cbor(header), "handoff is not a direct successor")
    tagged = _cbor(["RLD-CHECKPOINT", PROTOCOL, currency, *header])
    _require(hashlib.sha256(tagged).hexdigest() == after["checkpoint"],
             "different handoff checkpoint")
