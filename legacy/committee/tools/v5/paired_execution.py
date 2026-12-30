"""Compare the two complete V5 guest executions. Never count these as proofs."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cost_gate as gate
from cost_gate import meter, require, vm


def comparison(rows):
    require(len(rows) == 2 and set(rows) == set(gate.ARMS), "one row per order")
    base, candidate = (rows[key] for key in gate.ARMS)
    for field in ("source_digest", "image", "witness_sha256", "journal_sha256", "validators",
                  "inventory_keys", "currency", "domain", "segment_limit_po2"):
        require(base[field] == candidate[field], "mismatched " + field)
    for row in rows.values():
        require(row["status"] == "ADMISSION_EXECUTED_ONLY" and row["proof_generated"] is False
                and row["admission_verified"] is False and row["validators"] in (1, 4)
                and row["inventory_keys"] == 131072 * row["validators"]
                and 0 < row["user_cycles"] <= row["padded_cycles"], "execution scope")
    return {name: round(100 * (1 - candidate[name] / base[name]), 5)
            for name in ("user_cycles", "padded_cycles", "segments")}


def run(args):
    args.bin_dir = args.bin_dir.resolve(strict=True)
    args.scratch_parent = vm.scratch_directory(args.scratch_parent) if args.scratch_parent else None
    prover, cli = [args.bin_dir / name for name in ("rld-prover", "rld")]
    engine = args.bin_dir / "r0vm"
    files = {path: meter.sha(path) for path in (cli, prover, engine) if path.exists()}
    machine, pin = meter.machine(), json.loads(vm.PROFILE.read_bytes())
    modes = gate.check_modes(prover, args.scratch_parent)
    rows = {}
    result = dict(schema="RLD-V5-EXECUTION-ONLY-1", proof_generated=False, target_verified=False,
                  files={p.name: digest for p, digest in files.items()}, machine=machine,
                  modes=modes, rows=rows)
    for arm in gate.ARMS:
        gate.machine_checks(files, machine, pin)
        with tempfile.TemporaryDirectory(dir=args.scratch_parent) as tmp:
            path = Path(tmp)
            manifest = meter.stage(vm.scratch_directory(args.work), path)
            lab = vm.Lab(args.bin_dir, path)
            lab.env[gate.ORDER_ENV] = gate.V5_ORDER[arm]
            workload = dict(stage=args.stage, source_digest=pin["source_digest"],
                            witness_sha256=manifest["sha256"]["admission.cbor"],
                            segment_po2=args.segment_po2)
            rows[arm] = meter.trial(lab, args, workload)
            rows[arm]["order"] = gate.V5_ORDER[arm]
            gate.machine_checks(files, machine, pin)
            print(json.dumps({arm: rows[arm]["status"], "cycles": rows[arm]["padded_cycles"]}),
                  file=sys.stderr, flush=True)
    result["execution_only_reduction_percent"] = comparison(rows)
    return result


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--segment-po2", type=int, choices=(18, 19, 20), default=19)
    parser.add_argument("--threads", type=vm.positive, default=4)
    parser.add_argument("--scratch-parent", type=Path)
    parser.add_argument("--timeout", type=vm.positive, default=1200)
    parser.add_argument("--progress-seconds", type=vm.nonnegative, default=30)
    parser.set_defaults(stage="measure", max_rss_mib=6000, max_temp_mib=10000, max_address_mib=0)
    print(json.dumps(run(parser.parse_args()), indent=2, allow_nan=False))
