"""Measure an order subproof, excluding upstream roster preparation and admission."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import time
import sys


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def measure(folder, stream, workers):
    prover, verify = [folder / x for x in ("rld-inventory", "rld-check")]
    n, rem = divmod(stream.stat().st_size, 32)
    if rem or not 1025 <= n <= 524293:
        raise ValueError("inventory size")
    count = n - 1
    run = dict(full_admission=False, cost_target_evaluated=False,
               source="precomputed ordered key IDs", count=count, threads=workers,
               binaries={p.name: digest(p) for p in (prover, verify)},
               stream_sha256=digest(stream), stream_bytes=stream.stat().st_size, stages={})
    with tempfile.TemporaryDirectory() as root:
        key, claim, receipt = [Path(root) / x for x in ("key", "claim", "receipt")]
        for label, cmd in [
            ("compile_verifier_key", [prover, "key", str(count), key]),
            ("commit_statement", [prover, "claim", stream, claim]),
            ("prove_recursive", [prover, "prove", stream, receipt]),
            ("independent_verification", [verify, key, claim, receipt]),
        ]:
            start = time.monotonic_ns()
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            result = subprocess.run(cmd, check=True, cwd=root, stdout=subprocess.PIPE,
                                    env={**os.environ, "RAYON_NUM_THREADS": str(workers)})
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            elapsed = time.monotonic_ns() - start
            cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
            run["stages"][label] = dict(wall_ns=elapsed, cpu_ns=round(cpu*1e9))
            print(label, round(elapsed/1e9, 3), result.stdout.decode().strip(), file=sys.stderr, flush=True)
        profile, _, rest = result.stdout.decode().strip().partition(" ")
        if (profile not in ("RLD-V5-ORDER-1", "RLD-V5-ORDER-2")
                or rest != f"verified {count} commitments. No ledger authorization."):
            raise ValueError("unrecognized verifier result")
        run.update(kind=profile, key_sha256=digest(key), claim_sha256=digest(claim),
                   proof_sha256=digest(receipt), proof_bytes=receipt.stat().st_size,
                   key_bytes=key.stat().st_size, claim_bytes=claim.stat().st_size,
                   verified=True, peak_child_rss_kib=after.ru_maxrss)
    return run


if __name__ == "__main__":
    if not sys.platform.startswith("linux"):
        raise RuntimeError("requires Linux process accounting")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("bin_dir", type=Path)
    ap.add_argument("stream", type=Path)
    ap.add_argument("--threads", type=int, default=4, choices=range(1, 33))
    args = ap.parse_args()
    print(json.dumps(measure(args.bin_dir.resolve(), args.stream.resolve(), args.threads), indent=2))
