"""Cold Linux CPU cost of fresh complete succinct admissions, at a supplied tariff.

Compare two local prover builds, or two explicit V5 orders in one trusted build,
under one pinned binding and one independent rld verifier. No external results.
The exit code reflects measurement completeness, regardless of the cost difference.
"""
import argparse
from decimal import Decimal, InvalidOperation
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location("rld_gate_meter", Path(__file__).with_name("meter.py"))
meter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meter)
vm, require = meter.vm, meter.require
ARMS = ("baseline", "candidate")
V5_ORDER = {"baseline": "reference", "candidate": "packed"}
V5_MODES = {"modes": ["reference", "packed"], "profile": "RLD-V5-SUCCINCT-ADMISSION-1"}
ORDER_ENV = "RLD_V5_ADMISSION_ORDER"
SCALES = (1, 4)
MIN_PAIRS = 3
HOUR_NS = 3_600_000_000_000
SCHEMA = "RLD-COLD-ADMISSION-2"


def price(value):
    try:
        amount = Decimal(value)
    except InvalidOperation as exc:
        raise argparse.ArgumentTypeError("expected USD per CPU-hour") from exc
    if not amount.is_finite() or not 0 < amount <= 1_000_000 or amount.as_tuple().exponent < -12:
        raise argparse.ArgumentTypeError("expected a positive tariff with at most 12 decimals")
    return amount


def clock():
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (time.monotonic_ns(), time.process_time_ns(),
            round((children.ru_utime + children.ru_stime) * 1e9))


def interval(start):
    wall, host, child = [b - a for a, b in zip(start, clock(), strict=True)]
    return dict(wall_ns=wall, cpu_ns=host + child, children_cpu_ns=child)


def cost(cpu_ns, rate):
    return str(Decimal(cpu_ns) * rate / HOUR_NS)


class TimedLab(vm.Lab):
    """Keep assembly inside the measured interval. Verify the exact published bytes."""
    verified = None

    def assemble(self, record, receipt, genesis):
        require(not self.full_replay and not genesis.exists(), "expected a new succinct admission")
        # Read the native command's raw stdout before genesis.py reduces it to metrics.
        # An additional status such as a cache hit requires separate review.
        details = vm.load(receipt.parent / "result")
        require(set(details) == {"unconditional_verified", "image", "output", "receipt_bytes",
                                 "segments", "total_cycles", "user_cycles", "paging_cycles",
                                 "reserved_cycles"} and details["output"] == str(receipt)
                and details["unconditional_verified"] is True
                and details["image"] == self.pin["proof_profile"]["native_image"],
                "expected the pinned native proof command's complete result")
        before = vm.digest(receipt)
        start = clock()
        super().assemble(record, receipt, genesis)
        elapsed = interval(start)
        require(vm.private_file(genesis).stat().st_size > 0 and vm.digest(receipt) == before,
                "assembly did not verify the published receipt")
        self.verified = dict(receipt_sha256=before, **elapsed)


def validate(row, workload, assembly):
    require(workload["stage"] == "prove" and workload["profile"]["backend"] == meter.BACKEND
            and type(workload["validators"]) is int and workload["validators"] in SCALES
            and workload["inventory_keys"] == 131072 * workload["validators"],
            "only the locked succinct profile is eligible")
    meter.validate(row, workload)
    stats = row["proof_stats"]
    require(assembly is not None and assembly["receipt_sha256"] == row["receipt_sha256"]
            and assembly["wall_ns"] > 0 and assembly["children_cpu_ns"] > 0
            and row["currency"] == workload["currency"] and row["domain"] == workload["domain"]
            and row.get("backend", meter.BACKEND) == meter.BACKEND
            and row.get("cache_hit", False) is False and row.get("reused", False) is False
            and row["timeout_seconds"] == workload["timeout"]
            and row["elapsed_seconds"] <= workload["timeout"]
            and all(type(stats[k]) is int and stats[k] > 0
                    for k in ("segments", "user_cycles", "total_cycles"))
            and stats["user_cycles"] <= stats["total_cycles"],
            "missing fresh proof, independent verification or complete workload")


def machine_checks(files, machine, pin):
    require(meter.machine() == machine and json.loads(vm.PROFILE.read_bytes()) == pin,
            "machine or checked-in profile changed")
    for path, digest in files.items():
        require(meter.sha(path) == digest, "executable changed")


def select_provers(args):
    baseline = args.bin_dir / "rld-prover"
    candidate = args.candidate_prover
    if args.v5_admission_order:
        require(candidate is None or candidate.samefile(baseline),
                "V5 order comparison requires the same prover executable")
        return dict.fromkeys(ARMS, baseline)
    require(candidate is not None, "choose a candidate prover")
    return dict(baseline=baseline, candidate=candidate.resolve(strict=True))


def check_modes(prover, scratch):
    def unique_object(items):
        value = dict(items)
        require(len(value) == len(items), "duplicate admission-modes field")
        return value

    with tempfile.TemporaryDirectory(dir=scratch, prefix="modes-") as tmp:
        env = {"HOME": tmp, "TMPDIR": tmp, "LANG": "C", "PATH": os.defpath,
               "RISC0_PROVER": "local"}
        proc = subprocess.run([prover, "admission-modes"], cwd=tmp, env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        require(proc.returncode == 0, "prover does not support admission-modes")
        modes = json.loads(proc.stdout.decode("utf-8"), object_pairs_hook=unique_object)
        require(modes == V5_MODES, "expected the exact V5 succinct admission modes")
        return modes


def attempt(args, prover, source, manifest, workload, arm):
    # No source vault, prior receipt, worker socket or inherited prover environment.
    with tempfile.TemporaryDirectory(dir=source.parent, prefix="cold-") as tmp:
        local = Path(tmp)
        start = clock()
        try:
            staged = meter.stage(source, local)
            require(staged == manifest and not (local / "receipt.cbor").exists(),
                    "expected the same fresh public inputs")
            lab = TimedLab(args.bin_dir, local)
            lab.prover = prover
            lab.env["TMPDIR"] = tmp
            if args.v5_admission_order:
                lab.env[ORDER_ENV] = V5_ORDER[arm]
            row = meter.trial(lab, args, workload)
            validate(row, workload, lab.verified)
            require(vm.digest(local / "admission.cbor") == workload["witness_sha256"],
                    "admission changed during proof generation")
            result = dict(status="ADMISSION_VERIFIED", inclusive=interval(start),
                          independent_assembly=lab.verified, proof=row)
            if args.v5_admission_order:
                result["admission_order"] = lab.env[ORDER_ENV]
            return result
        except (vm.Failure, subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError) as exc:
            sample = meter.interrupted_sample(local, workload)
            status = sample["status"] if sample else (
                "TIMEOUT" if isinstance(exc, subprocess.TimeoutExpired) else "FAILED")
            return dict(status=status, error_type=type(exc).__name__, sample=sample,
                        inclusive=interval(start), admission_verified=False)


def summary(pairs, repeat, rate, *, v5_admission_order=False):
    """Called only on in-process observations. Charge full preparation to both options."""
    totals = {}
    if pairs:
        first = pairs[0]["workload"]
        require(all(p["validators"] == p["workload"]["validators"]
                    and all(p["workload"][k] == first[k]
                            for k in ("profile", "source_digest", "segment_po2", "timeout"))
                    for p in pairs), "incompatible trial settings")
    for count in SCALES:
        rows = [pair for pair in pairs if pair["validators"] == count]
        if (len(rows) != repeat or repeat < MIN_PAIRS
                or {p["iteration"] for p in rows} != set(range(repeat))):
            return None
        costs = {}
        for arm in ARMS:
            cpu = wall = 0
            for pair in rows:
                run = pair.get(arm)
                if not run or run["status"] != "ADMISSION_VERIFIED":
                    return None
                if v5_admission_order:
                    require(run.get("admission_order") == V5_ORDER[arm], "wrong admission order")
                validate(run["proof"], pair["workload"], run["independent_assembly"])
                for phase in (pair["preparation"], run["inclusive"]):
                    for name in ("cpu_ns", "wall_ns", "children_cpu_ns"):
                        require(type(phase[name]) is int and phase[name] > 0, "missing measured costs")
                    require(phase["cpu_ns"] >= phase["children_cpu_ns"], "invalid CPU accounting")
                    cpu += phase["cpu_ns"]
                    wall += phase["wall_ns"]
            costs[arm] = dict(cpu_ns=cpu, wall_ns=wall, modeled_usd=cost(cpu, rate))
        before, after = (costs[arm]["cpu_ns"] for arm in ARMS)
        # Same positive tariff cancels. A negative reduction means higher CPU cost.
        costs["reduction_percent"] = str(Decimal(100) * (before - after) / before)
        totals[str(count)] = costs
    require(len({p["workload"]["witness_sha256"] for p in pairs}) == 2 * repeat,
            "cold trials need distinct witnesses")
    return totals


def finish(report, args):
    """Classify the observed comparison without imposing a performance threshold."""
    totals = summary(report["pairs"], args.repeat, args.usd_per_cpu_hour,
                     v5_admission_order=args.v5_admission_order)
    builds = report["prover_sha256"]
    if not args.v5_admission_order and builds["baseline"] == builds["candidate"]:
        report["status"] = "IDENTICAL_BUILD_CONTROL"
    elif totals is not None:
        report.update(status="MEASURED", comparison=totals)
    return report


def benchmark(args):
    require(sys.platform.startswith("linux") and "RUST_LOG" not in os.environ,
            "use Linux without RUST_LOG")
    args.bin_dir = args.bin_dir.resolve(strict=True)
    cli = args.bin_dir / "rld"
    provers = select_provers(args)
    files = {}
    for path in (cli, *provers.values()):
        with path.open("rb") as f:
            require(path.is_file() and os.access(path, os.X_OK) and f.read(4) == b"\x7fELF",
                    "use trusted native Linux executables")
        files[path] = meter.sha(path)
    machine = meter.machine()
    pin = json.loads(vm.PROFILE.read_bytes())
    require(pin["proof_profile"]["backend"] == meter.BACKEND, "unexpected proof profile")
    scales = SCALES if args.validators is None else (args.validators,)
    options = {k: getattr(args, k) for k in ("threads", "segment_po2", "timeout",
               "max_rss_mib", "max_temp_mib", "max_address_mib", "repeat")}
    report = dict(schema=SCHEMA, status="INCOMPLETE",
                  machine=machine, options=options, validators=scales, profile=pin["proof_profile"],
                  source_digest=pin["source_digest"], cli_sha256=files[cli],
                  prover_sha256={k: files[v] for k, v in provers.items()},
                  meter_sha256=meter.sha(Path(meter.__file__)), genesis_sha256=meter.sha(meter.VM),
                  gate_sha256=meter.sha(Path(__file__)), os_page_cache_cleared=False,
                  modeled_usd_per_cpu_hour=str(args.usd_per_cpu_hour),
                  pricing="host + child CPU, full shared preparation per arm. Not a bill.",
                  pairs=[], comparison=None)
    if args.v5_admission_order:
        report["admission_modes"] = check_modes(provers["baseline"], args.scratch_parent)
    sources = set()
    for index in range(args.repeat):
        order = ARMS if index % 2 == 0 else ARMS[::-1]
        for count in scales:
            pair = dict(iteration=index, validators=count, order=order)
            report["pairs"].append(pair)
            machine_checks(files, machine, pin)
            with tempfile.TemporaryDirectory(prefix="rld-cold-", dir=args.scratch_parent) as tmp:
                base = vm.scratch_directory(Path(tmp))
                require(not any((p / ".git").exists() for p in base.parents), "scratch outside Git")
                source = base / "source"
                source.mkdir(mode=0o700)
                start = clock()
                try:
                    lab = vm.Lab(args.bin_dir, source)
                    lab.env.update(RAYON_NUM_THREADS=str(args.threads), TMPDIR=str(source))
                    lab.prepare(count)
                    manifest = vm.load(source / "manifest.json")
                except (vm.Failure, subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError) as exc:
                    pair.update(preparation=interval(start), error_type=type(exc).__name__,
                                status="TIMEOUT" if isinstance(exc, subprocess.TimeoutExpired)
                                else "PREPARATION_FAILED")
                    return report
                pair["preparation"] = interval(start)
                witness = manifest["sha256"]["admission.cbor"]
                require(witness not in sources and manifest["validators"] == count
                        and manifest["inventory_keys"] == 131072 * count,
                        "expected a fresh full inventory")
                sources.add(witness)
                workload = dict(stage="prove", profile=pin["proof_profile"],
                                source_digest=pin["source_digest"], witness_sha256=witness,
                                currency=manifest["currency"], domain=manifest["domain"],
                                validators=count, inventory_keys=manifest["inventory_keys"],
                                witness_bytes=manifest["witness_bytes"], timeout=args.timeout,
                                segment_po2=args.segment_po2)
                pair["workload"] = workload
                for arm in order:
                    machine_checks(files, machine, pin)
                    pair[arm] = attempt(args, provers[arm], source, manifest, workload, arm)
                    if args.v5_admission_order and pair[arm]["status"] != "ADMISSION_VERIFIED":
                        pair[arm]["requested_order"] = V5_ORDER[arm]
                    machine_checks(files, machine, pin)
                if any(pair[arm]["status"] != "ADMISSION_VERIFIED" for arm in ARMS):
                    return report
    return finish(report, args)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--bin-dir", type=Path, required=True, help="trusted baseline rld and rld-prover")
    parser.add_argument("--candidate-prover", type=Path, help="trusted candidate rld-prover")
    parser.add_argument("--v5-admission-order", action="store_true",
                        help="compare reference and packed using the same V5 succinct rld-prover")
    parser.add_argument("--usd-per-cpu-hour", type=price, required=True, help="assumed CPU tariff")
    parser.add_argument("--threads", type=vm.positive, required=True)
    parser.add_argument("--segment-po2", type=int, choices=(18, 19, 20), required=True)
    parser.add_argument("--validators", type=int, choices=SCALES, help="single-scale diagnostic only")
    parser.add_argument("--repeat", type=vm.positive, default=MIN_PAIRS)
    parser.add_argument("--timeout", type=vm.positive, default=3600, help="per prover, seconds")
    parser.add_argument("--scratch-parent", type=Path, help="private 0700 directory outside Git")
    parser.add_argument("--progress-seconds", type=vm.nonnegative, default=0)
    for name, default in (("rss", 6000), ("temp", 10000), ("address", 0)):
        parser.add_argument("--max-" + name + "-mib", type=vm.nonnegative, default=default)
    parser.set_defaults(stage="prove")
    args = parser.parse_args(argv)
    if not args.v5_admission_order and args.candidate_prover is None:
        parser.error("--candidate-prover is required without --v5-admission-order")
    if args.scratch_parent:
        args.scratch_parent = vm.scratch_directory(args.scratch_parent)
    return benchmark(args)


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        result = main()
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        sys.exit(0 if result["status"] == "MEASURED" else 1)
    except KeyboardInterrupt:
        sys.exit(130)
    except (vm.Failure, subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"Cost measurement stopped: {exc}")
