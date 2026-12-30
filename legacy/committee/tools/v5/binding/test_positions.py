"""Compare the streaming frontier to native admission and check negative cases."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def check(binary, fixture, validators):
    count = validators * 131073
    width = (count - 1).bit_length()
    mask = (1 << width) - 1
    source = fixture / "admission.cbor"
    pins = (fixture / "pins").read_text().split()
    expected = (fixture / "ids.bin").read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        stream, hint, bad = (root / f for f in ("stream", "hint", "bad"))
        rejects = 0

        def call(mode="restore", data=source, positions=hint, policy=pins, valid=False):
            nonlocal rejects
            proc = subprocess.run([binary, mode, data, *policy, positions, stream],
                                  capture_output=True, timeout=60)
            if proc.returncode != (0 if valid else 1):
                raise RuntimeError((proc.returncode, proc.stderr[:256]))
            if valid:
                report = json.loads(proc.stdout)
                if (stream.read_bytes() != expected or report["linear_unique"] is not True
                        or report["roots_recomputed"] != validators * 2 or report["count"] != count
                        or report["ledger_authority"] is not False):
                    raise RuntimeError("reference check differs")
                stream.unlink()
            elif stream.exists():
                raise RuntimeError("unverified stream leaked")
            else:
                rejects += 1

        call("pack", valid=True)
        call(valid=True)
        buf = hint.read_bytes()
        if len(buf) != (count * width + 7) // 8:
            raise ValueError("unexpected position size")
        word = int.from_bytes(buf[:8], "little")
        first, second = word & mask, (word >> width) & mask
        keep = word & ~((1 << (2 * width)) - 1)

        def prefix(i, j):
            return (keep | i | (j << width)).to_bytes(8, "little") + buf[8:]
        for data in [buf[:-1], buf + b"!", prefix(first, first), prefix(count, second),
                     prefix(second, first)]:
            bad.write_bytes(data)
            call(positions=bad)
        if count * width % 8:
            bad.write_bytes(buf[:-1] + bytes([buf[-1] | 128]))
            call(positions=bad)
        for i in range(3):
            altered = pins.copy()
            altered[i] = "00" * 32
            call(policy=altered)
        raw = bytearray(source.read_bytes())
        for i in range(validators):
            for offset in [1, 6 + 65536 * 34]:
                where = len(raw) - i * (35 + 2 * (5 + 65536 * 34)) - offset
                raw[where] ^= 1
                bad.write_bytes(raw)
                call(data=bad)
                raw[where] ^= 1
        for other in [raw[:-1], raw + b"!"]:
            bad.write_bytes(other)
            call(data=bad)
        print(f"{validators} validators, {len(buf)} position bytes, {rejects} rejected variants")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), int(sys.argv[3]))
