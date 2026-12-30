"""Derive an expected statement from a local path fixture, then exercise both binaries."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

TAG = b"RLD-V5-MERKLE-1"


def claim(path):
    if len(path) != 712:
        raise ValueError("path size")
    journal = (b"\x85\x78\x1eRLD-PUBLIC-INVENTORY-ADMISSION\x72RLD-PAYMENT-CTRL-5"
               + b"".join(b"\x58\x20" + path[i:i+32] for i in [0, 32, 64]))
    if len(journal) != 154:
        raise ValueError("CBOR encoding")
    return TAG + path[:200] + sha256(journal).digest()


def exercise(tools, fixture, output):
    fixture, tools = fixture.resolve(), tools.resolve()
    output.mkdir(exist_ok=False)
    statement, seal = output / "claim", output / "proof"
    raw = fixture.read_bytes()
    expected = claim(raw)
    statement.write_bytes(expected)
    vk = output / "vk"
    vk.write_bytes((tools / "vk").read_bytes())
    subprocess.run([tools / "rld-path", "prove", fixture, seal], check=True, timeout=1200)
    verifier = [tools / "rld-path-check", vk]
    subprocess.run([*verifier, statement, seal], check=True)
    data = seal.read_bytes()

    def reject(argv):
        r = subprocess.run(argv, timeout=30, capture_output=True)
        if r.returncode != 1 or b"panicked" in r.stderr:
            raise RuntimeError(f"unexpected rejection status {r.returncode}: {r.stderr[:128]!r}")

    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad"
        for offset in (0, 32, 64, 96, 131, 135, 136, 168, 200):
            changed = bytearray(expected)
            changed[len(TAG) + offset] ^= 1
            bad.write_bytes(changed)
            reject([*verifier, bad, seal])
        for blob in (data + b"\0", data[:-1], data[:-1] + bytes([data[-1] ^ 1])):
            bad.write_bytes(blob)
            reject([*verifier, statement, bad])
        for blob in (raw[:-1], raw + b"\0", raw[:128] + b"\0\0\0\2" + raw[132:],
                     raw[:132] + b"\0\1\0\0" + raw[136:]):
            bad.write_bytes(blob)
            reject([tools / "rld-path", "prove", bad, Path(tmp) / "unexpected"])
    files = (vk, statement, seal)
    (output / "SHA256SUMS").write_text("".join(
        f"{sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in files))
    print(f"{fixture.name}: {len(data)} proof bytes, 16 negative cases")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("tools", "fixture", "output"):
        p.add_argument(field, type=Path)
    exercise(**vars(p.parse_args()))
