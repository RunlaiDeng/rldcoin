"""Linux host benchmark. Uses public fixtures only. Does not invoke a zkVM."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import tempfile

import cryptography
from cryptography.hazmat.backends.openssl import backend
from auth import PUBLIC_BYTES, key_id, validate_public
from inventory import (Context, KEYS, SHARDS, POOLS, RAW, inspect, digest,
                       leaf, node, read_exact, check)

CONTEXT = Context(digest(b"RLD-V5-TEST-CURRENCY"), digest(b"RLD-V5-TEST-DOMAIN"), 1, 1)


def reference(folders):
    """Materialized input, flat 65536-leaf trees, one global sort, no cache."""
    all_keys, roster = [], []
    raw = [[read_exact(d / f"{pool}-{i:02}", RAW)
            for pool in POOLS for i in range(SHARDS)] for d in folders]
    for folder, shards in zip(folders, raw, strict=True):
        identity = read_exact(folder / "identity", PUBLIC_BYTES)
        validate_public(identity)
        row = [key_id(identity)]
        all_keys.append(row[0])
        for which, pool in enumerate(POOLS):
            prefix = CONTEXT.prefix(row[0], pool)
            level = []
            for chunk in shards[which*SHARDS:(which+1)*SHARDS]:
                for i in range(0, RAW, PUBLIC_BYTES):
                    public = chunk[i:i+PUBLIC_BYTES]
                    validate_public(public)
                    kid = key_id(public)
                    all_keys.append(kid)
                    level.append(leaf(prefix, len(level), kid))
            check(len(level) == KEYS, "pool capacity")
            while len(level) > 1:
                level = [node(level[i], level[i+1]) for i in range(0, len(level), 2)]
            row.append(level[0])
        roster.append(tuple(row))
    all_keys.sort()
    check(all(all_keys[i-1] < all_keys[i] for i in range(1, len(all_keys))), "shared key")
    return tuple(sorted(roster))


def sample(pid):
    """Approximate upper-side RSS sum. Shared pages count once per process."""
    pages = 0
    for path in Path("/proc").iterdir():
        if path.name.isdecimal():
            try:
                if os.getpgid(int(path.name)) == pid:
                    pages += int((path / "statm").read_text().split()[1])
            except (FileNotFoundError, ProcessLookupError):
                pass
    return pages


def run(args):
    folders = [args.directory / str(i) for i in range(args.validators)]
    start = time.monotonic_ns()
    if args.mode == "flat":
        roster = reference(folders)
        record = {}
    else:
        expected = bytes.fromhex(args.expected) if args.expected else None
        result = inspect(CONTEXT, folders, args.scratch, workers=args.workers,
                         cache=args.scratch / "cache", expected=expected)
        roster = result.roster
        record = dict(commitment=result.commitment.hex(), cache_hits=result.cache_hits)
    return dict(mode=args.mode, seconds=(time.monotonic_ns() - start) / 1e9,
                roster_sha256=digest(b"".join(b"".join(row) for row in roster)).hex(), **record)


def measure(args):
    if not sys.platform.startswith("linux"):
        raise RuntimeError("RSS sampling requires Linux")
    runs = []
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("flat", "parallel", "reuse"):
            command = [sys.executable, "-B", str(Path(__file__).resolve()),
                       str(args.directory), "--validators", str(args.validators),
                       "--workers", str(args.workers), "--scratch", tmp, "--mode", mode]
            if mode == "reuse":
                command += ["--expected", runs[1]["commitment"]]
            with subprocess.Popen(command, stdout=subprocess.PIPE, start_new_session=True) as proc:
                peak = 0
                while proc.poll() is None:
                    peak = max(peak, sample(proc.pid))
                    time.sleep(0.02)
                check(proc.returncode == 0, "benchmark subprocess failed")
                record = json.load(proc.stdout)
            check(peak > 0, "missing process-group RSS samples")
            record["sampled_sum_rss_bytes"] = peak * os.sysconf("SC_PAGE_SIZE")
            runs.append(record)
    check(len({r["roster_sha256"] for r in runs}) == 1, "flat and sharded roots differ")
    check(runs[1]["cache_hits"] == 0 and runs[2]["cache_hits"] == args.validators * 32
          and runs[1]["commitment"] == runs[2]["commitment"], "reuse mismatch")
    cpu = next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                if s.startswith("model name")), platform.machine())
    return dict(status="HOST_INVENTORY_ONLY", proof_generated=False,
                python=platform.python_version(), cpu=cpu, cpus=len(os.sched_getaffinity(0)),
                cryptography=cryptography.__version__, openssl=backend.openssl_version_text(),
                validators=args.validators, pool_keys=args.validators * 2 * KEYS,
                pool_bytes=args.validators * 2 * KEYS * PUBLIC_BYTES, shard_bytes=RAW,
                parallel_workers=args.workers, rss_sample_ms=20, runs=runs)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--validators", type=int, choices=(1, 4), required=True)
    p.add_argument("--workers", type=int, choices=range(1, 9), default=4)
    p.add_argument("--mode", choices=("flat", "parallel", "reuse"), help=argparse.SUPPRESS)
    p.add_argument("--scratch", type=Path, help=argparse.SUPPRESS)
    p.add_argument("--expected", help=argparse.SUPPRESS)
    args = p.parse_args()
    print(json.dumps(run(args) if args.mode else measure(args), indent=2))
