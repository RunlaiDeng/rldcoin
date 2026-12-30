"""Recover independent V5 worker outputs into a fresh, private local directory.

Only known plan jobs are examined. Each accepted file goes through the real
local verify-root and atomic import, even when another worker supplied it.
A complete recovery also reruns the runner's full-plan verify mode.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from exchange import collect
from schedule import private, require, tree


def recover(runner, plan, sources, out, workers, timeout):
    require("RISC0_DEV_MODE" not in os.environ, "development mode forbidden")
    require(runner.is_absolute() and runner.is_file() and os.access(runner, os.X_OK),
            "expected absolute trusted verifier")
    require(1 <= workers <= 8 and 1 <= timeout <= 86400, "invalid workers or timeout")
    private(plan)
    jobs, parents = tree(plan)
    require(1 <= len(sources) <= 32 and all(
        p.is_dir() and not p.is_symlink() and not p.samefile(plan) for p in sources),
        "expected local directories containing worker outputs")
    out.mkdir(mode=0o700)
    private(out)

    def run(mode, *args):
        subprocess.run([runner, mode, plan, *args], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, timeout=timeout, check=True,
                       env=dict(PATH=os.defpath, HOME=str(out.absolute()), LANG="C"))

    # Reconstruct the expected statements and enforce the complete dependency
    # tree before evaluating any candidate, including a cached aggregate.
    run("host")

    def accept(name):
        rejected = []
        for idx, folder in enumerate(sources):
            candidate = folder / f"{name}.receipt"
            if not os.path.lexists(candidate):
                continue
            try:
                row = collect(runner, plan, out, name, candidate)
            except (subprocess.CalledProcessError, ValueError):
                rejected.append(idx)
                continue
            return name, row, rejected
        return name, None, rejected

    verified, rejected, missing = {}, {}, []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for name, row, failures in pool.map(accept, jobs):
            if failures:
                rejected[name] = failures
            if row is None:
                missing.append(name)
            else:
                verified[name] = row
    root = next(name for name in jobs if name not in parents)
    if not missing:
        run("verify", out)
    # A recovered range is not an admission proof. A partial plan is never
    # reported as complete, even if the root itself has been recovered.
    return dict(status="PARTIAL" if missing else "PLAN_VERIFIED",
                root=root, root_kind=verified[root]["status"] if not missing else None,
                ledger_authority=False, verified_jobs=len(verified), total_jobs=len(jobs),
                missing=missing, rejected_source_indices=rejected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option in ("runner", "plan", "out"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True, action="append",
                        help="Local copy of a worker's public outputs, up to 32 directories")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=3600, help="Seconds per full-plan check")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        summary = recover(args.runner, args.plan, args.source, args.out, args.workers, args.timeout)
        print(json.dumps(summary))
        if summary["status"] == "PARTIAL":
            sys.exit(2)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"V5 recovery failed: {error}")
