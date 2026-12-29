"""Summarize a complete V5 execution measurement. This can never verify admission."""
import argparse
import json
from pathlib import Path


LEAF_KEYS = (256, 512, 1024, 2048, 4096)


def layout(validators, leaf_keys):
    if type(validators) is not int or validators not in (1, 4, 7):
        raise ValueError("invalid roster size")
    if type(leaf_keys) is not int or leaf_keys not in LEAF_KEYS:
        raise ValueError("invalid leaf size")
    for v in range(validators):
        for pool in ("native", "controller"):
            label = f"v{v}_{pool}"
            for i in range(16):
                shard = f"{label}_{i:02}"
                if leaf_keys < 4096:
                    for j in range(4096 // leaf_keys):
                        yield f"{shard}_part{j:02}", True
                yield shard, leaf_keys == 4096
            yield label, False
    yield "roster", False


def summarize(rows, validators=1, leaf_keys=4096):
    expected = list(layout(validators, leaf_keys))
    if ([r["name"] for r in rows] != [name for name, _ in expected]
            or len({r["image"] for r in rows}) != 1):
        raise ValueError("expected ordered and complete validator measurement")
    leaves = []
    for row, (_, leaf) in zip(rows, expected, strict=True):
        if row["proof_verified"] is not False:
            raise ValueError("not an execution-only measurement")
        if not leaf:
            if row["status"] != "HOST_ONLY":
                raise ValueError("unexpected aggregate result")
        else:
            if row["status"] != "EXECUTED_ONLY" or not all(
                    type(row[k]) is int and row[k] > 0 for k in ("segments", "user_cycles", "padded_cycles")):
                raise ValueError("unexecuted or invalid shard")
            if row["user_cycles"] > row["padded_cycles"]:
                raise ValueError("invalid cycle count")
            leaves.append(row)
    return dict(proof_verified=False, admission_verified=False, image=rows[-1]["image"],
                roster_journal_sha256=rows[-1]["journal_sha256"], executed_shards=len(leaves),
                host_only_parents=len(rows) - len(leaves), totals={k: sum(r[k] for r in leaves)
                    for k in ("segments", "user_cycles", "padded_cycles")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("--validators", type=int, choices=(1, 4, 7), default=1)
    parser.add_argument("--leaf-keys", type=int, choices=LEAF_KEYS, default=4096)
    args = parser.parse_args()
    print(json.dumps(summarize(list(map(json.loads, args.results.read_bytes().splitlines())),
                               args.validators, args.leaf_keys)))
