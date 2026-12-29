"""Check a public fixture produced by admission_stream fixture and export."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile

POOL = 65536
ARRAY = b"\x9a\x00\x01\x00\x00"
ID = b"\x58\x20"


def expected(witness, pins, count):
    """Independently parse only the definite-length, fixed-width public inventory tail."""
    tag = b"RLD-PUBLIC-INVENTORY-ADMISSION"
    journal = b"\x85\x78" + bytes([len(tag)]) + tag + b"\x72RLD-PAYMENT-CTRL-5"
    context = sha256(journal + b"".join(ID + bytes.fromhex(p) for p in pins)).digest()
    offset = len(witness) - 1 - count * (35 + 2 * (len(ARRAY) + POOL * 34))
    ids = []

    def take(prefix):
        nonlocal offset
        if not witness.startswith(prefix, offset):
            raise ValueError("unexpected public inventory layout")
        offset += len(prefix)

    def key():
        nonlocal offset
        take(ID)
        ids.append(witness[offset:offset+32])
        offset += 32

    take(bytes([0x80 + count]))
    for _ in range(count):
        take(b"\x83")
        key()
        for _ in range(2):
            take(ARRAY)
            for _ in range(POOL):
                key()
    if offset != len(witness) or bytes(32) in ids or len(set(ids)) != len(ids):
        raise ValueError("bad commitments")
    return context + b"".join(sorted(ids))


def test(binary, folder, count):
    path = folder / "admission.cbor"
    stream = folder / "ids.bin"
    pins = (folder / "pins").read_text().split()
    witness = path.read_bytes()
    encoded = stream.read_bytes()
    if count not in (1, 4) or len(pins) != 3 or expected(witness, pins, count) != encoded:
        raise ValueError("context or sorted inventory differs")

    def verify(source=path, trusted=pins, target=stream, ok=False):
        task = subprocess.run([binary, "check", source, *trusted, target],
                              capture_output=True, timeout=60)
        if task.returncode != (0 if ok else 1):
            raise RuntimeError(f"unexpected result {task.returncode}: {task.stderr[:256]!r}")

    verify(ok=True)
    for i in range(3):
        altered = pins.copy()
        altered[i] = sha256(bytes.fromhex(pins[i])).hexdigest()
        verify(trusted=altered)
    with tempfile.TemporaryDirectory() as scratch:
        bad = Path(scratch) / "altered"
        for data in (witness + b"\x00", witness[:-1] + bytes([witness[-1] ^ 1])):
            bad.write_bytes(data)
            verify(source=bad)
        for data in (encoded[32:], bytes(32) + encoded[32:], encoded[:-32] + encoded[-64:-32],
                     encoded + bytes(32)):
            bad.write_bytes(data)
            verify(target=bad)
    print(f"{count} validators: exact journal and sorted inventory, 9 rejections")


if __name__ == "__main__":
    test(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), int(sys.argv[3]))
