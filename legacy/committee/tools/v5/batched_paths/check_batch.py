"""Independently count exact subpaths for the pinned public eight-vote fixture.

Optional checks compare the prover's statistics and invoke the original
rld-path-check with a locally built, pinned verification key on each proof.
Counts are not timings. Check the joint statement separately with
settlement_proof/verify.py and a full replay of both signed histories.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

V5 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(V5))
from membership.check import claim

EVIDENCE = V5 / "evidence/paired"
PIN = "5c3fa63b8361840c36b33d0df1e69afe2c3d06bb2635caa1e02ce63903e8706a"
VK = "095f32100d2fd6cfed6274c004433fefca1ad93c1c8fe2d4817a9098e072c77e"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def chain(path, position):
    require(len(path) == 712, "witness length")
    pool, slot = int(position == 5), (0, 1, 2, 3, 4, 0, 0, 1)[position]
    require(path[128:136] == bytes(3) + bytes([pool]) + slot.to_bytes(4, "big"), "vote order")
    label = (b"\x6eRLD-NATIVE-KEY", b"\x72RLD-CONTROLLER-KEY")[pool]
    protocol, field = b"\x72RLD-PAYMENT-CTRL-5", b"\x58\x20"
    ids = b"".join(field + path[offset:offset+32] for offset in (0, 32, 96))
    # All eight pinned votes use canonical one-byte slots 0..4.
    leaf = b"\x88" + label + protocol + ids + bytes([0, slot]) + field + path[136:168]
    child = sha256(leaf).digest()
    prefix = b"\x85\x6cRLD-KEY-NODE" + protocol + field + path[:32]
    result = []
    for depth in range(16):
        sibling = path[200+32*depth:232+32*depth]
        index = slot >> depth
        result.append((path[:32], index, child, sibling))
        left, right = (sibling, child) if index & 1 else (child, sibling)
        child = sha256(prefix + field + left + field + right).digest()
    require(child == path[168:200], "wrong root")
    return result


def plan(paths):
    require(len(paths) == 8, "eight paths required")
    chains = [chain(path, i) for i, path in enumerate(paths)]
    # At each depth compare the entire ordered sequence of original inputs.
    def count(width):
        return len({tuple(row[i:i+width]) for row in chains for i in range(0, 16, width)})
    return dict(paths=8, logical_nodes=128, unique_nodes=count(1),
                logical_joins=[64, 32, 16, 8], unique_joins=[count(w) for w in (2, 4, 8, 16)],
                leaves=8, finishes=8, circuit_builds=7, local_verifications=264, ledger_authority=False)


def verify(checker, key, members, claims):
    require(sha256(key.read_bytes()).hexdigest() == VK, "wrong local verifier key")
    hashes = []
    with tempfile.TemporaryDirectory() as tmp:
        statement, seal = Path(tmp) / "claim", Path(tmp) / "proof"
        for i, public in enumerate(claims):
            src = members / f"proof{i}"
            require(not src.is_symlink() and src.is_file() and 0 < src.stat().st_size <= 1 << 20,
                    "bad proof file")
            raw = src.read_bytes()
            seal.write_bytes(raw)
            hashes.append(sha256(raw).hexdigest())
            for expected, code in ((public, 0), (claims[(i+1) % len(claims)], 1)):
                statement.write_bytes(expected)
                proc = subprocess.run([checker, key, statement, seal], capture_output=True, timeout=60,
                                      stdin=subprocess.DEVNULL)
                require(proc.returncode == code and b"panicked" not in proc.stderr,
                        f"unexpected membership result {i}: {proc.stderr[-300:]!r}")
    return hashes


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--statistics", type=Path, help="JSON stdout from rld-batched-paths")
    for field in ("checker", "key", "members"):
        p.add_argument("--" + field, type=Path)
    args = p.parse_args()
    raw = (EVIDENCE / "paths.bin").read_bytes()
    require(len(raw) == 8*712 and sha256(raw).hexdigest() == PIN, "unexpected paths")
    paths = [raw[i:i+712] for i in range(0, len(raw), 712)]
    expected = plan(paths)
    if args.statistics:
        result = json.loads(args.statistics.read_bytes())
        require(json.dumps(result, sort_keys=True) == json.dumps(expected, sort_keys=True),
                "node and verification counts disagree")
    output = dict(expected=expected, statistics_compared=args.statistics is not None,
                  proofs_verified=0, rotated_claims_rejected=0, full_proof_cost_evaluated=False)
    if args.checker or args.key or args.members:
        require(args.checker and args.key and args.members, "need checker, key and members")
        claims = [claim(path) for path in paths]
        hashes = verify(args.checker, args.key, args.members, claims)
        output.update(proofs_verified=len(hashes), rotated_claims_rejected=len(hashes), proof_sha256=hashes)
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"batch check failed: {exc}")
