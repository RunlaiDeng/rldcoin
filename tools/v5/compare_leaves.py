"""Cold, paired CPU timings for the same sampled ORDER-2 statement. No ledger receipts."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import time

ROSTER = "e0016a971fdd9d262157642a3c6da20a0f5565cc47af29934c10cb82793da7fd"
N = 8196


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def command(args, threads):
    before = time.monotonic_ns()
    child = subprocess.Popen(args, stdout=subprocess.DEVNULL, env=dict(os.environ, RAYON_NUM_THREADS=str(threads)))
    _, status, usage = os.wait4(child.pid, 0)
    child.returncode = os.waitstatus_to_exitcode(status)
    wall = time.monotonic_ns() - before
    if child.returncode:
        raise RuntimeError(f"{args[0]} returned {child.returncode}")
    return dict(cpu_ns=round((usage.ru_utime + usage.ru_stime)*1e9),
                wall_ns=wall, peak_rss_kib=usage.ru_maxrss)


def compare(args):
    raw = args.stream.read_bytes()
    if sha256(raw).hexdigest() != ROSTER:
        raise ValueError("expected the reproducible 4-validator stream")
    # Stratified public subset: every 64th row plus all four trailing commitments.
    sample = raw[:32] + b"".join(raw[i:i+32] for i in range(32, len(raw)-128, 64*32)) + raw[-128:]
    if len(sample) != 32 * (N+1):
        raise ValueError("unexpected length")
    base, candidate, checker = [args.bin_dir.resolve(strict=True)/n
                                 for n in ("rld-inventory", "rld-shards", "rld-check")]
    report = dict(scope="8196-row ORDER-2 subproof from existing sorted IDs, no domain assembly",
                  full_proof=False, threads=args.threads, input_sha256=sha256(sample).hexdigest(),
                  roster_sha256=ROSTER, binaries={x.name: digest(x) for x in [base, candidate, checker]},
                  trials=[])
    keys = {}
    for mode in ("original", "fused", "fused", "original", "original", "fused"):
        with tempfile.TemporaryDirectory() as tmp:
            ids, vk, claim, seal = (Path(tmp)/name for name in ("ids", "vk", "claim", "proof"))
            ids.write_bytes(sample)
            compiler = [base, "key"] if mode == "original" else [candidate, "key", "2048"]
            prover = [base, "prove"] if mode == "original" else [candidate, "prove", "2048", "0"]
            metrics = dict(key=command([*compiler, str(N), vk], args.threads),
                           claim=command([base, "claim", ids, claim], args.threads),
                           generate_and_combine=command([*prover, ids, seal], args.threads))
            ids.unlink()
            metrics["verify"] = command([checker, vk, claim, seal], args.threads)
            if (report.setdefault("claim_sha256", digest(claim)) != digest(claim)
                    or keys.setdefault(mode, digest(vk)) != digest(vk)):
                raise RuntimeError("compiler or public input mismatch")
            report["trials"].append(dict(mode=mode, vk_sha256=digest(vk), proof_sha256=digest(seal),
                                         proof_bytes=seal.stat().st_size, stages=metrics))
            print(mode, metrics, flush=True)
    if keys["original"] == keys["fused"]:
        raise RuntimeError("expected distinct circuit keys")
    for label, names in [("generation", ["generate_and_combine"]), ("all_order_stages", list(metrics))]:
        totals = {mode:sum(t["stages"][name]["cpu_ns"] for t in report["trials"]
                           if t["mode"] == mode for name in names) for mode in keys}
        report[label] = dict(cpu_ns=totals, reduction_percent=round(
            100 * (1 - totals["fused"] / totals["original"]), 5))
    with args.output.open("x") as f:
        json.dump(report, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bin_dir", type=Path)
    p.add_argument("stream", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--threads", type=int, choices=range(1,33), default=4)
    compare(p.parse_args())
