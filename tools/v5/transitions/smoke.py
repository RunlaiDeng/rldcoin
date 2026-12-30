"""Exercise recursive arithmetic, including a synthetic Mint, without creating any coins."""
from hashlib import sha256
from pathlib import Path
from subprocess import run
import argparse
import tempfile

TAG = b"RLD-V5-FLOW-1"
REWARD = 10**24
MAX_COUNT = 4096 * 1_000_000


def digest(label):
    return sha256(f"RLD-V5-FLOW-SAMPLE-{label}".encode()).digest()


def amounts(*values):
    return b"".join(n.to_bytes(16, "big") for n in values)


def sample(count=MAX_COUNT - 1):
    rows = []
    previous = 0
    for i in range(4):
        minted = int(i == 0)
        root = 4095 if minted else 0
        slot = 999999 if minted else 0
        ids = [digest(label) for label in ("currency", "domain", "configuration", "cover",
                                           f"header{i}", f"header{i+1}", f"root{i}", f"root{i+1}")]
        ids.extend([bytes(32) if minted else digest(f"output{i}"), digest(f"output{i+1}"),
                    digest(f"batch{i}")])
        row = b"".join(ids) + b"".join(v.to_bytes(4, "big") for v in (i+1, minted, root, slot, count))
        fees = [0, 0, 0] if minted else [1, 2, 3]
        change = 0 if minted else 2**47 + 5
        paid = previous + REWARD*minted - change - sum(fees)
        row += amounts(count*REWARD, (count+minted)*REWARD, previous, paid, change,
                       *fees, 1, 2, 3, minted*REWARD)
        if len(row) != 564:
            raise ValueError("bad fixture")
        rows.append(row)
        count += minted
        previous = paid
    return TAG + b"".join(rows)


def negative(cmd):
    proc = run(cmd, capture_output=True)
    if proc.returncode != 1 or b"panicked" in proc.stderr:
        raise RuntimeError(f"expected clean rejection, got {proc.returncode} {proc.stderr[:300]}")


def exercise(folder, data, out):
    out.mkdir(mode=0o700)
    prover, verify = [folder / name for name in ("rld-flow", "rld-flow-check")]
    trace, key, claim, seal = [out / name for name in ("trace", "vk", "claim", "proof")]
    n, rest = divmod(len(data)-len(TAG), 564)
    if rest or n not in (2, 4):
        raise ValueError("expected a pair of payments or four arithmetic steps")
    trace.write_bytes(data)
    run([prover, "key", str(n), key], check=True)
    run([prover, "claim", trace, claim], check=True)
    run([prover, "prove", trace, seal], check=True)
    trace.unlink()
    run([verify, key, claim, seal], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "untrusted"
        raw = seal.read_bytes()
        for altered in [raw[:-1], raw + b"!", bytes([raw[0]^1]) + raw[1:]]:
            bad.write_bytes(altered)
            negative([verify, key, claim, bad])
        for pos in (len(TAG) + 7, len(TAG) + 8, -1):
            changed = bytearray(claim.read_bytes())
            changed[pos] ^= 1
            bad.write_bytes(changed)
            negative([verify, key, bad, seal])
    print(f"{n} rows, proof {len(raw)} bytes, SHA-256 {sha256(raw).hexdigest()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--native", type=Path, help="export from the staged native test")
    args = parser.parse_args()
    exercise(args.bin_dir.resolve(), args.native.read_bytes() if args.native else sample(), args.output)
