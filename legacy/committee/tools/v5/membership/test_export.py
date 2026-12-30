"""Independent SHA-256 reference for the pinned public native admission fixtures."""
from hashlib import sha256
from pathlib import Path
from struct import pack
import argparse
import subprocess
import tempfile

COUNT = 65536
FIELD = b"\x58\x20"
POOL = b"\x9a\x00\x01\x00\x00"
WIDTH = len(POOL) + COUNT * 34
ROW = 35 + 2 * WIDTH
PROTOCOL = b"\x72RLD-PAYMENT-CTRL-5"
SLOTS = (0, 23, 24, 255, 256, 65535)


def reference(raw, pins, n, index, pool):
    currency, domain, config = map(bytes.fromhex, pins)
    offset = len(raw) - n * ROW - 1
    row = offset + 1 + index * ROW
    if (raw[offset] != 0x80 + n or raw[row:row + 3] != b"\x83" + FIELD
            or not 0 <= index < n or pool not in (0, 1)):
        raise ValueError("unexpected roster")
    validator = raw[row+3:row+35]
    start = row + 35 + pool * WIDTH
    if raw[start:start+5] != POOL:
        raise ValueError("pool size")
    start += 5
    tag = (b"RLD-NATIVE-KEY", b"RLD-CONTROLLER-KEY")[pool]
    header = (b"\x88" + bytes([0x60 + len(tag)]) + tag + PROTOCOL
              + FIELD + currency + FIELD + domain + FIELD + validator + b"\x00")
    parent = b"\x85\x6cRLD-KEY-NODE" + PROTOCOL + FIELD + currency + FIELD
    layer = []
    for slot in range(COUNT):
        pos = start + 34 * slot
        if raw[pos:pos+2] != FIELD:
            raise ValueError("invalid commitment field")
        encoded = (bytes([slot]) if slot < 24 else bytes([24, slot])
                   if slot < 256 else b"\x19" + pack(">H", slot))
        layer.append(sha256(header + encoded + raw[pos:pos+34]).digest())
    paths = {slot: [] for slot in SLOTS}
    for depth in range(16):
        for slot, path in paths.items():
            path.append(layer[(slot >> depth) ^ 1])
        layer = [sha256(parent + layer[i] + FIELD + layer[i+1]).digest()
                 for i in range(0, len(layer), 2)]
    root, = layer
    prefix = b"\x83" + FIELD + validator + FIELD
    descriptor = raw[:offset]
    root_at = descriptor.find(prefix)
    if root_at < 0 or descriptor.count(prefix) != 1:
        raise ValueError("validator descriptor")
    root_at += len(prefix) + 34 * pool
    if descriptor[root_at:root_at+32] != root:
        raise ValueError("reference tree differs from descriptor")
    return {i: (currency + domain + config + validator + pack(">II", pool, i)
                + raw[start+34*i+2:start+34*(i+1)] + root + b"".join(paths[i]))
            for i in SLOTS}


def exercise(binary, folder, n):
    witness = folder / "admission.cbor"
    raw = witness.read_bytes()
    pins = (folder / "pins").read_text().split()
    if len(pins) != 3 or n not in (1, 4):
        raise ValueError("expected a public admission fixture")
    with tempfile.TemporaryDirectory() as tmp:
        output, bad = Path(tmp) / "path", Path(tmp) / "corrupt"

        def trial(index=0, pool=0, slot=0, source=witness, trusted=pins, expected=None):
            result = subprocess.run([binary, source, *trusted, str(index), str(pool), str(slot), output],
                                    timeout=60, capture_output=True)
            if expected is None:
                if result.returncode != 1 or output.exists() or b"panicked" in result.stderr:
                    raise RuntimeError(f"expected rejection: {result.stderr[:128]!r}")
            else:
                if result.returncode or len(expected) != 712 or output.read_bytes() != expected:
                    raise RuntimeError(f"path or reference mismatch: {result.stderr[:128]!r}")
                output.unlink()

        for pool, index in enumerate((0, n-1)):
            for slot, expected in reference(raw, pins, n, index, pool).items():
                trial(index, pool, slot, expected=expected)
        for i, value in enumerate(pins):
            changed = list(pins)
            changed[i] = sha256(bytes.fromhex(value)).hexdigest()
            trial(trusted=changed)
        trial(index=n)
        trial(pool=2)
        trial(slot=65536)
        # Even an unselected pool or validator is covered by full admission.
        for content in (raw + b"\x00", raw[:-1], raw[:-1] + bytes([raw[-1] ^ 1])):
            bad.write_bytes(content)
            trial(source=bad)
    print(f"{n} validators, 12 authenticated paths match byte-for-byte, 9 rejections")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("validators", type=int, choices=(1, 4))
    args = parser.parse_args()
    exercise(args.binary.resolve(), args.fixture.resolve(), args.validators)
