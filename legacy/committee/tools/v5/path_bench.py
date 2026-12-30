"""Four-validator public path construction only. No signatures, ledger or zkVM."""
import argparse
import json
import os
from pathlib import Path
import platform
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

import cryptography

from bench import CONTEXT
from committee import Committee, opening
from inventory import KEYS, SHARD, check, inspect, verify_member
from paths import Index, TREE_BYTES, build


def reference(committee, folders, pool, position):
    members = sorted((opening(d, committee.context, pool, position) for d in folders),
                     key=lambda m: m.identity)
    for member, (identity, native, controller) in zip(members, committee.inventory.roster,
                                                       strict=True):
        check(identity == member.identity, "reference identity")
        expected = native if pool == "native" else controller
        verify_member(committee.context, identity, pool, expected, position,
                      member.public, member.path)
    return tuple(members)


def measure(directory, workers, repeat):
    folders = [directory / str(i) for i in range(4)]
    positions = [("native", 0), ("native", SHARD), ("controller", KEYS - 1)]
    known = json.loads(Path(__file__).with_name("evidence").joinpath("host-4.json").read_bytes())
    commitment = next(r["commitment"] for r in known["runs"] if r["mode"] == "parallel")
    with TemporaryDirectory() as tmp:
        base = Path(tmp)
        target = base / "index"
        start = perf_counter_ns()
        inventory = inspect(CONTEXT, folders, base, workers=workers)
        admitted = perf_counter_ns()
        check(inventory.cache_hits == 0 and inventory.commitment.hex() == commitment,
              "expected the public four-validator fixture")
        committee = Committee(CONTEXT, inventory, 1)
        before_build = perf_counter_ns()
        build(committee, folders, target, workers=workers)
        built = perf_counter_ns()
        index = Index(committee, folders, target)
        opened = perf_counter_ns()
        size = sum(p.stat().st_size for p in (target / "trees").iterdir())
        check(size == 8 * TREE_BYTES, "incomplete index")
        runs = []
        for iteration in range(repeat):
            order = ["reference", "indexed"] if iteration % 2 == 0 else ["indexed", "reference"]
            for pool, position in positions:
                sample = dict(iteration=iteration, pool=pool, position=position, order=order)
                results = {}
                for method in order:
                    before = perf_counter_ns()
                    if method == "reference":
                        members = reference(committee, folders, pool, position)
                    else:
                        members = index.openings(pool, position)
                    sample[method + "_ms"] = (perf_counter_ns() - before) / 1e6
                    results[method] = members
                check(results["reference"] == results["indexed"], "different member or path")
                runs.append(sample)
    cpu = platform.machine()
    info = Path("/proc/cpuinfo")
    if info.exists():
        cpu = next((s.split(":", 1)[1].strip() for s in info.read_text().splitlines()
                    if s.startswith("model name")), cpu)
    return dict(status="HOST_PATHS_ONLY", scope=__doc__, proof_generated=False,
                python=platform.python_version(), cryptography=cryptography.__version__,
                cpu=cpu, cpus=len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity")
                else os.cpu_count(), build_workers=workers, validators=4,
                os_page_cache_cleared=False, commitment=commitment, index_bytes=size,
                inventory_inspect_ms=(admitted - start) / 1e6,
                build_ms=(built - before_build) / 1e6, open_ms=(opened - built) / 1e6,
                all_openings_identical=True, members_per_opening=4, runs=runs,
                median_reference_ms=median(r["reference_ms"] for r in runs),
                median_indexed_ms=median(r["indexed_ms"] for r in runs))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="public fixture.py four-validator directory")
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=4)
    parser.add_argument("--repeat", type=int, choices=range(2, 11), default=2)
    args = parser.parse_args()
    print(json.dumps(measure(args.directory, args.workers, args.repeat), indent=2))
