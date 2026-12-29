"""Summarize a complete one-validator measurement. This can never verify admission."""
import argparse
import json
from pathlib import Path


def summarize(rows):
    expected = [name for pool in ("native", "controller")
                for name in [*(f"v0_{pool}_{i:02}" for i in range(16)), f"v0_{pool}"]]
    if [r["name"] for r in rows] != expected + ["roster"] or len({r["image"] for r in rows}) != 1:
        raise ValueError("expected one ordered, complete validator measurement")
    leaves = []
    for row in rows:
        if row["proof_verified"] is not False:
            raise ValueError("not an execution-only measurement")
        if row["name"] in ("roster", "v0_native", "v0_controller"):
            if row["status"] != "HOST_ONLY":
                raise ValueError("unexpected aggregate result")
        else:
            if row["status"] != "EXECUTED_ONLY" or not all(
                    type(row[k]) is int and row[k] > 0 for k in ("segments", "user_cycles", "padded_cycles")):
                raise ValueError("unexecuted or invalid shard")
            leaves.append(row)
    return dict(proof_verified=False, admission_verified=False, image=rows[-1]["image"],
                roster_journal_sha256=rows[-1]["journal_sha256"], executed_shards=len(leaves),
                host_only_parents=3, totals={k: sum(r[k] for r in leaves)
                                             for k in ("segments", "user_cycles", "padded_cycles")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    print(json.dumps(summarize(list(map(json.loads, parser.parse_args().results.read_bytes().splitlines())))))
