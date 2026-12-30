"""Public, reproducible CPU workload. All keys are known test keys. Never use for funds."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey


def test_key(i):
    seed = sha256(b"RLD-V5-TEST-ONLY/" + i.to_bytes(8, "big")).digest()
    return MLDSA65PrivateKey.from_seed_bytes(seed)


def public_at(i):
    return test_key(i).public_key().public_bytes_raw()


def write_shard(task):
    path, first = task
    with path.open("xb") as f:
        for index in range(first, first + 4096):
            f.write(public_at(index))


def generate(directory, count, workers):
    if count not in (1, 4, 7) or not 1 <= workers <= 8:
        raise ValueError("expected 1, 4 or 7 validators and 1..8 CPU workers")
    directory.mkdir(mode=0o700)
    tasks = []
    for v in range(count):
        dst = directory / str(v)
        dst.mkdir()
        (dst / "identity").write_bytes(public_at(v))
        for pool in ("native", "controller"):
            for shard in range(16):
                tasks.append((dst / f"{pool}-{shard:02}", 128 + 4096 * len(tasks)))
    with ProcessPoolExecutor(workers) as executor:
        list(executor.map(write_shard, tasks))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--validators", type=int, default=4)
    parser.add_argument("--workers", type=int, default=4)
    options = parser.parse_args()
    start = time.monotonic()
    generate(options.directory, options.validators, options.workers)
    print(f"public test fixture generation: {time.monotonic()-start:.3f}s")
