"""Measure only the eight-worker join on the four-validator public vector."""
from hashlib import sha256
from pathlib import Path
import argparse
import json
import os
import resource
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
VK = "727da353eb0a8e71db814c7e7c27c15307056378964840c246a251709dbff7fe"
CLAIM = "de2d908f125046acedf2cccf3c46f52505198562c020066a28b5aeb466e1bb2b"
STREAM = "e0016a971fdd9d262157642a3c6da20a0f5565cc47af29934c10cb82793da7fd"


def digest(file):
    return sha256(file.read_bytes()).hexdigest()


def clock():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return time.monotonic_ns(), round((r.ru_utime + r.ru_stime) * 1e9)


def measure(args):
    join = args.bin_dir.resolve() / "rld-aggregate"
    checker = args.bin_dir.resolve() / "rld-check"
    vector = HERE / "evidence/order-524292"
    key, claim = vector / "vk", vector / "claim"
    if digest(key) != VK or digest(claim) != CLAIM or digest(args.stream) != STREAM:
        raise ValueError("not the pinned public sample")
    raw = args.stream.read_bytes()
    paths = [args.parts / f"proof-{i}" for i in range(8)]
    row = dict(scope="last seven order-proof merges only", full_proof_cost=False,
               mode=args.mode, threads=args.threads, join_sha256=digest(join),
               checker_sha256=digest(checker), vk_sha256=VK, claim_sha256=CLAIM,
               shards=[digest(p) for p in paths])
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        tail, out = root / "tail", root / "root"
        tail.write_bytes(raw[-128:])

        def invoke(cmd):
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, timeout=900,
                           env=dict(os.environ, RAYON_NUM_THREADS=str(args.threads)))

        start = clock()
        if args.mode == "batch":
            invoke([join, "batch", "65536", tail, out, *paths])
        else:
            span = 65536
            while len(paths) > 1:
                parents = []
                for i in range(0, len(paths), 2):
                    final = len(paths) == 2
                    target = out if final else root / f"pair-{span}-{i}"
                    invoke([join, str(span), paths[i], paths[i+1], target] + ([tail] if final else []))
                    parents.append(target)
                paths, span = parents, 2*span
        stop = clock()
        invoke([checker, key, claim, out])
        done = clock()
        row.update(join_wall_ns=stop[0]-start[0], join_cpu_ns=stop[1]-start[1],
                   verification_wall_ns=done[0]-stop[0], verification_cpu_ns=done[1]-stop[1],
                   proof_bytes=out.stat().st_size, proof_sha256=digest(out))
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("pairwise", "batch"))
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("parts", type=Path)
    parser.add_argument("stream", type=Path)
    parser.add_argument("--threads", type=int, choices=range(1, 33), default=4)
    print(json.dumps(measure(parser.parse_args()), indent=2))
