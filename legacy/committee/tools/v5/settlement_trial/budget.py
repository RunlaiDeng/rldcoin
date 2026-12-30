"""Paired Linux cost of the fixed, full-data RLD research settlement.

Use only an already known public S1 test nonce. Each arm creates both inventories
and the signed S1-S5/D1-D2 histories, then its own verifier runs in a new process.
The reference verifier also audits an independent byte copy in a separate process.
No proof generation, mining, nonce discovery, ledger writes or network access.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import tempfile
import time


ARMS = ("reference", "candidate")
PROGRAMS = ("settlement_trial", "verify_pair")
PHASES = ("generation", "cold_verification", "reference_interop")
METRICS = ("cpu_ns", "wall_ns", "peak_rss_kib")
INVENTORIES = ("source-inventory.cbor", "destination-inventory.cbor")
HISTORY = ("policy.json", "currency.cbor", "s5.cbor", "d2.cbor")
LIMITS = dict(zip((*INVENTORIES, *HISTORY),
                  (20 << 20, 20 << 20, 16384, 65536, 16 << 20, 16 << 20), strict=True))
BACKEND = "rld-v5-ml-dsa-65-import-replay-1"
SINGLE_COPY = "rld-v5-ml-dsa-65-single-copy-1"
REWARD = 10**24


def require(ok, message):
    if not ok:
        raise ValueError(message)


def nonce_text(value):
    if not re.fullmatch(r"0|[1-9][0-9]{0,19}", value) or int(value) >= 1 << 64:
        raise argparse.ArgumentTypeError("one canonical decimal public S1 nonce required")
    return value


def parse(raw):
    def unique(items):
        obj = dict(items)
        require(len(items) == len(obj), "duplicate JSON key")
        return obj

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(obj) is dict, "expected a JSON object")
    return obj


def check_result(data, generation, verification, *, single_copy=False):
    policy, run, check = map(parse, (data["policy.json"], generation, verification))
    require(run["research_only"] is True and run["settlement_replayed"] is True
            and run["ledger_authority"] is False and run["succinct"] is False
            and run["source"] == policy["s5"] and run["destination"] == policy["d2"],
            "wrong settlement profile or tips")
    return check_verification(policy, check, single_copy=single_copy)


def check_verification(policy, check, *, single_copy=False):
    # The local harness chooses the profile, never the sender or the receipt.
    require(type(single_copy) is bool, "expected locally selected research profile")
    backend = SINGLE_COPY if single_copy else BACKEND
    require(check["backend"] == backend and check["both_histories_replayed"] is True
            and check["ledger_authority"] is False and check["succinct"] is False
            and all(type(check[k]) is int and check[k] == 0 for k in ("mint_root", "mint_slot")),
            "expected a full import-profile replay with S1 at (0,0)")
    for name in ("currency", "destination", "source_configuration", "destination_configuration",
                 "source_genesis", "destination_genesis", "s5", "d1", "d2", "controller", "ticket_digest"):
        require(re.fullmatch("[0-9a-f]{64}", policy[name]) and int(policy[name], 16), "invalid policy ID")
    for name, key in (("source_export", "s5"), ("reservation", "d1"), ("destination_tip", "d2"),
                      ("controller", "controller"), ("currency", "currency")):
        require(check[name] == policy[key], "settlement does not match policy")
    a = check["amounts"]
    for x in [check["mint"], check["source_root"], check["destination_root"],
              a["recipient_output"], a["destination_fee_output"]]:
        require(re.fullmatch("[0-9a-f]{64}", x) and int(x, 16), "missing output or root")
    require(a["recipient_output"] != a["destination_fee_output"]
            and a["recipient_atoms"] == policy["recipient_atoms"] == "86"
            and a["destination_fee_atoms"] == policy["destination_fee_atoms"] == "1"
            and a["destination_credit_atoms"] == "87"
            and a["issued_atoms"] == str(REWARD) and a["destination_issued_atoms"] == "0",
            "unexpected credit or issuance")
    left = [a["source_unspent_atoms"], a["source_service_atoms"]]
    require(all(re.fullmatch("[1-9][0-9]{0,24}", x) for x in left)
            and sum(map(int, left)) + 87 == REWARD, "combined balance mismatch")
    return check


def files(root):
    folder = root / "history"
    require(not folder.is_symlink() and folder.is_dir()
            and {p.name for p in root.iterdir()} == {*INVENTORIES, "history"}
            and {p.name for p in folder.iterdir()} == set(HISTORY), "unexpected public files")
    data = {}
    for name, limit in LIMITS.items():
        path = (root if name in INVENTORIES else folder) / name
        require(not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1
                and 0 < path.stat().st_size <= limit, f"invalid {name}")
        data[name] = path.read_bytes()
    return data


def invoke(cmd, root, timeout):
    env = {"LANG": "C", "PATH": os.defpath, "HOME": str(root), "TMPDIR": str(root),
           "RLD_PUBLIC_INVENTORY": str(root / INVENTORIES[0]),
           "RLD_DESTINATION_INVENTORY": str(root / INVENTORIES[1])}
    # getrusage(RUSAGE_CHILDREN).ru_maxrss is a historical high-water mark.
    # wait4 isolates this child's peak in KiB, even after a larger generation.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start = time.monotonic_ns()
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                              cwd=root, env=env, start_new_session=True) as proc:
            while True:
                pid, status, usage = os.wait4(proc.pid, os.WNOHANG)
                if pid:
                    proc.returncode = os.waitstatus_to_exitcode(status)
                    wall = time.monotonic_ns() - start
                    break
                if time.monotonic_ns() - start > timeout * 10**9:
                    os.killpg(proc.pid, signal.SIGKILL)
                    raise TimeoutError(f"{cmd[0].name} exceeded the time budget")
                time.sleep(0.001)
        if proc.returncode:
            err.seek(0)
            raise ValueError(f"{cmd[0].name} failed ({proc.returncode}): {err.read(512)!r}")
        out.seek(0)
        raw = out.read(65537)
        require(0 < len(raw) <= 65536, "invalid output length")
    cpu = round((usage.ru_utime + usage.ru_stime) * 10**9)
    return raw, dict(cpu_ns=cpu, wall_ns=wall, peak_rss_kib=usage.ru_maxrss)


def arm_trial(programs, original, nonce, timeout):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        gen, generation = invoke([programs["settlement_trial"], "replay", nonce, "history"], root, timeout)
        public = files(root)
        inputs = [Path("history") / key for key in HISTORY]
        verified, cold = invoke([programs["verify_pair"], *inputs], root, timeout)
        require(files(root) == public, "cold verifier changed public files")
        check_result(public, gen, verified)
    with tempfile.TemporaryDirectory() as independent:
        root = Path(independent).resolve()
        (root / "history").mkdir()
        for key, raw in public.items():
            ((root if key in INVENTORIES else root / "history") / key).write_bytes(raw)
        external, interop = invoke([original, *inputs], root, timeout)
        require(external == verified and files(root) == public, "reference verifier mismatch")
    outputs = dict(public, generator_stdout=gen, verifier_stdout=verified)
    return outputs, dict(generation=generation, cold_verification=cold, reference_interop=interop)


def summarize(rows, pairs):
    require(type(pairs) is int and pairs > 0 and len(rows) == 2 * pairs, "incomplete pairs")
    totals = {}
    for arm in ARMS:
        totals[arm] = {k: dict.fromkeys(METRICS, 0) for k in (*PHASES, "core", "including_interop")}
    for index, row in enumerate(rows):
        pair, j = divmod(index, 2)
        expected = ARMS[(pair + j) % 2]
        require(row["pair"] == pair + 1 and row["arm"] == expected, "wrong pair order")
        for phase in PHASES:
            scopes = [phase, "including_interop"]
            if phase != "reference_interop":
                scopes.append("core")
            for name in METRICS:
                value = row[phase][name]
                require(type(value) is int and value > 0, "invalid measurement")
                for scope in scopes:
                    out = totals[expected][scope]
                    out[name] = max(out[name], value) if name == "peak_rss_kib" else out[name] + value
    before, after = (totals[arm]["core"]["cpu_ns"] for arm in ARMS)
    return dict(totals=totals, paired_replay_cost_evaluated=pairs >= 3,
                core_replay_cpu_reduction_percent=(round(100*(before-after)/before, 5) if pairs >= 3 else None),
                compressed_proof_target_evaluated=False, full_proof_cost_reduction_percent=None)


def fingerprints(paths):
    return {arm: {key: sha256(path.read_bytes()).hexdigest() for key, path in entries.items()}
            for arm, entries in paths.items()}


def benchmark(args):
    require(sys.platform == "linux", "Linux wait4 required")
    require(args.pairs > 0 and args.timeout > 0, "positive pair count and timeout required")
    nonce = nonce_text(args.nonce)
    paths = {arm: {key: (getattr(args, arm) / key).resolve(strict=True) for key in PROGRAMS}
             for arm in ARMS}
    for entries in paths.values():
        require(all(p.is_file() and os.access(p, os.X_OK) for p in entries.values()),
                "expected executable files")
    before = fingerprints(paths)
    require(before["reference"] != before["candidate"], "identical executable sets")
    rows, first = [], None
    for index in range(args.pairs):
        for arm in (ARMS if index % 2 == 0 else ARMS[::-1]):
            require(fingerprints(paths) == before, "binary changed during trial")
            outputs, times = arm_trial(paths[arm], paths["reference"]["verify_pair"], nonce, args.timeout)
            if first is None:
                first = outputs
            require(first == outputs, "public files or result bytes differ across runs")
            rows.append(dict(pair=index+1, arm=arm, **times))
    require(fingerprints(paths) == before, "binary changed during trial")
    return dict(scope="Signed two-domain research settlement, full-data replay only",
                notice="These replay timings exclude succinct proof generation and cannot quantify full proof costs.",
                core="generation including both inventories, 7 signed steps and internal checks + own cold verification",
                interop="additional reference verify_pair process on a fresh byte copy, reported separately",
                timing="child CPU and elapsed ns, peak child RSS KiB; Python checks and copying excluded",
                new_process_each_phase=True, os_page_cache_cleared=False, public_s1_nonce=nonce,
                test_witness_repeated=True, nonce_search=False, pairs=args.pairs,
                machine=platform.machine(), kernel=platform.release(), executable_sha256=before,
                public_files_and_stdout={k: dict(bytes=len(v), sha256=sha256(v).hexdigest())
                                         for k, v in first.items()},
                settlement=parse(first["verifier_stdout"]), runs=rows, **summarize(rows, args.pairs))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for arm in ARMS:
        p.add_argument("--" + arm, type=Path, required=True)
    p.add_argument("--nonce", type=nonce_text, required=True, help="known public S1 test nonce only")
    p.add_argument("--pairs", type=int, default=3, help="one pair is a smoke test only")
    p.add_argument("--timeout", type=int, default=900, help="seconds per process")
    os.umask(0o077)
    try:
        print(json.dumps(benchmark(p.parse_args()), indent=2))
    except (ValueError, OSError, TypeError, KeyError, argparse.ArgumentTypeError) as error:
        p.exit(1, f"benchmark incomplete: {error}\n")
