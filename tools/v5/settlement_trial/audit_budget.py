"""Offline consistency check for budget.py JSON. Never executes supplied files.

Optionally compare the six public files against a separately retained fixture
and the four binaries against independently supplied builds. Neither unsigned
timings nor settlement validity can be authenticated by this audit. Use the
trusted verify_pair executable separately for full settlement validation.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re


ARMS = ("reference", "candidate")
PHASES = ("generation", "cold_verification", "reference_interop")
METRICS = ("cpu_ns", "wall_ns", "peak_rss_kib")
PROFILE = dict(
    scope="Signed two-domain research settlement, full-data replay only",
    notice="These replay timings exclude succinct proof generation and cannot quantify full proof costs.",
    core="generation including both inventories, 7 signed steps and internal checks + own cold verification",
    interop="additional reference verify_pair process on a fresh byte copy, reported separately",
    timing="child CPU and elapsed ns, peak child RSS KiB; Python checks and copying excluded",
    new_process_each_phase=True, os_page_cache_cleared=False, test_witness_repeated=True, nonce_search=False,
)
# Fixed public research inputs from settlement_trial inventories (domains 1 and 21).
# None depends on a successful Mint or timing result.
SOURCE, DEST = "source-inventory.cbor", "destination-inventory.cbor"
FIXED = {
    SOURCE: (4457359, "857bbcb75ebe54aca9f3b12dd4a6cc7a85805da3df78e8f17d275c08671685f5"),
    DEST: (4457359, "6069f0727731cb68c50fbe8e8f9124379114a6b03d482cddc998a5b55254ffd4"),
    "currency.cbor": (408, "595ad5cfbe6f397aa3ec757a363fad6d56263432b2114089e7747f117bb1f078"),
}
LIMITS = {**{name: size for name, (size, _) in FIXED.items()},
          "policy.json": 16384, "s5.cbor": 16 << 20, "d2.cbor": 16 << 20}
CURRENCY = "309274c5bff8342f9def73338adf57731403aa3821f631e975b6135a6d633167"
GENESIS = "858684307dd1a62cbe12f5d192331ec7058c97c8946004757214aed3752d8f13"
AMOUNTS = dict(issued_atoms=str(10**24), source_unspent_atoms=str(10**24-98),
               source_service_atoms="11", destination_issued_atoms="0",
               destination_credit_atoms="87", recipient_atoms="86", destination_fee_atoms="1")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read(path, limit):
    require(path.is_file() and not path.is_symlink(), f"expected regular file {path}")
    with path.open("rb") as file:
        data = file.read(limit + 1)
    require(0 < len(data) <= limit, f"invalid size of {path}")
    return data


def parse(data):
    def unique(items):
        obj = dict(items)
        require(len(obj) == len(items), "duplicate JSON key")
        return obj

    def invalid(value):
        raise ValueError(f"nonfinite JSON number {value}")

    obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
    require(type(obj) is dict, "expected JSON object")
    return obj


def fields(obj, keys, name):
    require(type(obj) is dict and obj.keys() == set(keys), f"wrong fields in {name}")


def compact(obj):
    # The pinned Rust examples print sorted serde_json::Value maps via println!.
    return (json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n").encode()


def expect(obj, constants):
    for key, value in constants.items():
        # Compare JSON types as well as values (in particular false, 0 and 0.0).
        require(key in obj and compact(obj[key]) == compact(value), f"incorrect {key}")


def identifier(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) and int(value, 16),
            "invalid identifier or digest")
    return bytes.fromhex(value)


def recompute(rows, pairs):
    require(type(pairs) is int and pairs > 0 and type(rows) is list and len(rows) == 2*pairs,
            "incomplete paired measurements")
    by_arm = {arm: [] for arm in ARMS}
    for i, row in enumerate(rows):
        fields(row, ("arm", "pair", *PHASES), "run")
        pair = i//2 + 1
        order = ARMS if pair % 2 else ARMS[::-1]
        expect(row, dict(pair=pair, arm=order[i % 2]))
        for phase in PHASES:
            fields(row[phase], METRICS, phase)
            require(all(type(x) is int and 0 < x < 2**63 for x in row[phase].values()),
                    f"invalid {phase} measurement")
        by_arm[row["arm"]].append(row)

    def aggregate(records, phases):
        samples = [row[p] for row in records for p in phases]
        return dict(cpu_ns=sum(s["cpu_ns"] for s in samples),
                    wall_ns=sum(s["wall_ns"] for s in samples),
                    peak_rss_kib=max(s["peak_rss_kib"] for s in samples))

    groups = dict(core=PHASES[:2], including_interop=PHASES, **{p: (p,) for p in PHASES})
    totals = {arm: {k: aggregate(data, phases) for k, phases in groups.items()}
              for arm, data in by_arm.items()}
    before, after = (totals[arm]["core"]["cpu_ns"] for arm in ARMS)
    return dict(totals=totals, paired_replay_cost_evaluated=pairs >= 3,
                core_replay_cpu_reduction_percent=round((before-after)*100/before, 5) if pairs >= 3 else None,
                compressed_proof_target_evaluated=False, full_proof_cost_reduction_percent=None)


def check_settlement(s):
    fixed = dict(backend="rld-v5-ml-dsa-65-import-replay-1", currency=CURRENCY,
                 mint_root=0, mint_slot=0, ledger_authority=False, succinct=False,
                 both_histories_replayed=True)
    ids = ("controller", "mint", "source_export", "reservation", "destination_tip",
           "source_root", "destination_root")
    fields(s, (*fixed, *ids, "amounts"), "settlement")
    expect(s, fixed)
    money = s["amounts"]
    outputs = ("recipient_output", "destination_fee_output")
    fields(money, (*AMOUNTS, *outputs), "amounts")
    expect(money, AMOUNTS)
    values = [identifier(s[k]) for k in ids] + [identifier(money[k]) for k in outputs]
    require(len(set(values)) == len(values), "duplicate settlement identifiers")


def check_bytes(info, data, name):
    require(info == dict(bytes=len(data), sha256=sha256(data).hexdigest()), f"{name} digest or size")


def check_manifest(manifest, s):
    run = dict(source=s["source_export"], destination=s["destination_tip"], research_only=True,
               settlement_replayed=True, ledger_authority=False, succinct=False)
    stdout = {"generator_stdout": compact(run), "verifier_stdout": compact(s)}
    fields(manifest, (*LIMITS, *stdout), "public file manifest")
    for name, entry in manifest.items():
        fields(entry, ("bytes", "sha256"), name)
        identifier(entry["sha256"])
        size = entry["bytes"]
        require(type(size) is int and 0 < size <= LIMITS.get(name, 65536), f"{name} size")
        if name in FIXED:
            require((size, entry["sha256"]) == FIXED[name], f"wrong fixed research input {name}")
        if name in stdout:
            check_bytes(entry, stdout[name], name)
    require(len({x["sha256"] for x in manifest.values()}) == len(manifest), "duplicate public files")


def check_header(raw, currency, domain, sequence, config, root, tip, predecessor=None):
    # Certified[0] contains a 10-field Checkpoint. Reproduce codec::tagged for
    # this fixed shape to connect the reported tip and state root to its bytes.
    cid = b"\x58\x20" + identifier(currency)
    start = b"\x84\x8a\x75RLD-NATIVE-RELATION-1" + cid + b"\x58\x20" + domain + bytes([sequence])
    end = len(start) + 6*34
    require(raw.startswith(start) and len(raw) > end, "wrong checkpoint prefix")
    tail = [raw[i:i+34] for i in range(len(start), end, 34)]
    require(all(x.startswith(b"\x58\x20") for x in tail)
            and tail[2][2:] == identifier(root) and tail[4][2:] == identifier(config)
            and (predecessor is None or tail[0][2:] == identifier(predecessor)), "checkpoint fields")
    tagged = b"\x8d\x6eRLD-CHECKPOINT\x72RLD-PAYMENT-CTRL-5" + cid + raw[2:end]
    require(sha256(tagged).hexdigest() == tip, "checkpoint digest")


def check_fixture(directory, manifest, s):
    require(directory.is_dir() and not directory.is_symlink(), "invalid fixture directory")
    history = directory / "history"
    aliases = {SOURCE: SOURCE, DEST: DEST}
    if not history.exists():
        history = directory / "result"
        aliases = {SOURCE: "src", DEST: "dst"}
    require(history.is_dir() and not history.is_symlink(), "invalid history directory")
    data = {}
    for key, limit in LIMITS.items():
        path = directory / aliases[key] if key in aliases else history / key
        data[key] = read(path, limit)
        check_bytes(manifest[key], data[key], key)
    pins = parse(data["policy.json"])
    known = dict(currency=CURRENCY, source_genesis=GENESIS, controller=s["controller"],
                 s5=s["source_export"], d1=s["reservation"], d2=s["destination_tip"],
                 recipient_atoms=AMOUNTS["recipient_atoms"], destination_fee_atoms=AMOUNTS["destination_fee_atoms"])
    ids = ("destination", "source_configuration", "destination_configuration", "destination_genesis", "ticket_digest")
    fields(pins, (*known, *ids), "policy")
    expect(pins, known)
    for key in ids:
        identifier(pins[key])
    source = data["currency.cbor"][3:35]
    destination = identifier(pins["destination"])
    require(source != destination, "duplicate domains")
    check_header(data["s5.cbor"], CURRENCY, source, 5, pins["source_configuration"], s["source_root"], pins["s5"])
    check_header(data["d2.cbor"], CURRENCY, destination, 2, pins["destination_configuration"],
                 s["destination_root"], pins["d2"], pins["d1"])


def check_builds(builds, reference, candidate):
    require((reference is None) == (candidate is None), "supply both build directories")
    fields(builds, ARMS, "executable hashes")
    require(builds["reference"] != builds["candidate"], "identical builds")
    for name, directory in zip(ARMS, (reference, candidate), strict=True):
        fields(builds[name], ("settlement_trial", "verify_pair"), name)
        for program, digest in builds[name].items():
            identifier(digest)
            if directory is not None:
                raw = read(directory / program, 256 << 20)
                require(sha256(raw).hexdigest() == digest, f"wrong {name} {program}")


def audit(report, fixture=None, reference=None, candidate=None, nonce=None):
    stats = recompute(report.get("runs"), report.get("pairs"))
    fields(report, (*PROFILE, *stats, "public_s1_nonce", "pairs", "machine", "kernel", "executable_sha256",
                    "public_files_and_stdout", "settlement", "runs"), "budget")
    expect(report, PROFILE)
    expect(report, stats)
    for key in ("machine", "kernel"):
        value = report[key]
        require(type(value) is str and value.strip() and value.isprintable(), f"invalid {key}")
    n = report["public_s1_nonce"]
    require(type(n) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", n) and int(n) < 2**64
            and (nonce is None or n == nonce), "invalid or unexpected public S1 nonce")
    check_builds(report["executable_sha256"], reference, candidate)
    s, manifest = report["settlement"], report["public_files_and_stdout"]
    check_settlement(s)
    check_manifest(manifest, s)
    if fixture is not None:
        check_fixture(fixture, manifest, s)
    return dict(scope=PROFILE["scope"], notice=PROFILE["notice"], pairs=report["pairs"],
                report_consistent=True, public_files_compared=fixture is not None,
                binaries_compared=reference is not None, reported_nonce_compared=nonce is not None,
                timings_authenticated=False, settlement_reverified=False, ledger_authority=False, **stats)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("report", type=Path)
    parser.add_argument("--fixture", type=Path, help="src, dst, result/ or the budget.py history/ layout")
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--nonce", help="compare the reported public S1 nonce to this decimal value")
    args = parser.parse_args()
    try:
        result = audit(parse(read(args.report, 16 << 20)), args.fixture, args.reference, args.candidate, args.nonce)
        print(json.dumps(result, indent=2))
    except (KeyError, OSError, TypeError, ValueError, RecursionError) as error:
        parser.exit(1, f"budget audit rejected: {error}\n")
