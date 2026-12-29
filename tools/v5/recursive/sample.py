"""Public ML-DSA-65 workload with a synthetic context, never a roster or wallet."""
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from auth import key_id
from fixture import public_at


def sample(slots):
    if slots not in (512, 1024):
        raise ValueError("expected 512 or 1024 sample slots per pool")
    ids = [key_id(public_at(i)) for i in range(4)]
    for pool in range(8):
        first = 128 + 65536 * pool
        ids.extend(key_id(public_at(i)) for i in range(first, first + slots))
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate ID in fixture")
    context = sha256(f"RLD-V5-ORDER-TEST-4x2x{slots}".encode()).digest()
    return context + b"".join(sorted(ids))


if __name__ == "__main__":
    path = Path(sys.argv[1])
    data = sample(int(sys.argv[2]))
    with path.open("xb") as f:
        f.write(data)
    print(sha256(data).hexdigest())
