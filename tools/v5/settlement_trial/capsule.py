"""Lossless transport of both signed histories. Always perform a complete independent replay.

The receiver pins its own policy, verifier and both public inventories. The
payload has fixed fields, no paths and no executable content. Compression
reduces repeated transcript data. It does not give succinct verification.
"""
import argparse
from hashlib import sha256
import json
import lzma
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import budget

TAG = b"RLD-V5-PAIR-TRANSCRIPT-1"
HEADER = struct.Struct(">32s32s32s32sIII")
FILES = ("currency.cbor", "s5.cbor", "d2.cbor")
LIMITS = (65536, 2 << 20, 2 << 20)
WIRE = 5 << 20
MEMORY = 24 << 20
require = budget.require


def digest(raw):
    return sha256(raw).digest()


def bounded(path, cap):
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular files required")
    with path.open("rb") as f:
        raw = f.read(cap + 1)
    require(0 < len(raw) <= cap, "unexpected file size")
    return raw


def context(policy, source, destination):
    return (digest(bounded(policy, 16384)), digest(bounded(source, 20 << 20)),
            digest(bounded(destination, 20 << 20)))


def encode(pins, parts):
    require(len(parts) == 3 and all(0 < len(x) <= limit for x, limit in zip(parts, LIMITS)),
            "invalid transcript sizes")
    plain = b"".join(parts)
    header = HEADER.pack(*pins, digest(plain), *map(len, parts))
    compressed = lzma.compress(plain, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=2)
    result = TAG + header + compressed
    require(len(result) <= WIRE, "transport size")
    return result


def decode(pins, packet):
    start = len(TAG) + HEADER.size
    require(packet.startswith(TAG) and start < len(packet) <= WIRE, "transport framing")
    fields = HEADER.unpack_from(packet, len(TAG))
    require(fields[:3] == pins, "local policy or inventory mismatch")
    lengths = fields[4:]
    require(all(0 < x <= limit for x, limit in zip(lengths, LIMITS)), "decoded size")
    inflater = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MEMORY)
    try:
        raw = inflater.decompress(packet[start:], max_length=sum(lengths) + 1)
    except lzma.LZMAError as exc:
        raise ValueError("invalid transcript stream") from exc
    require(inflater.eof and not inflater.unused_data and inflater.check == lzma.CHECK_CRC64
            and len(raw) == sum(lengths) and digest(raw) == fields[3], "invalid transcript")
    a, b, _ = lengths
    return raw[:a], raw[a:a+b], raw[a+b:]


def replay(verifier, policy, source, destination, packet):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        p, s, d = (root / name for name in ("local.json", "src", "dst"))
        for new, old, cap in [(p, policy, 16384), (s, source, 20 << 20), (d, destination, 20 << 20)]:
            new.write_bytes(bounded(old, cap))
        parts = decode(context(p, s, d), packet)
        for name, raw in zip(FILES, parts, strict=True):
            (root / name).write_bytes(raw)
        # An XZ checksum or a digest is never an authorization decision.
        result = subprocess.run([verifier.resolve(strict=True), p, *FILES], cwd=root,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=1800,
                                env={"RLD_PUBLIC_INVENTORY": str(s), "RLD_DESTINATION_INVENTORY": str(d)})
        require(result.returncode == 0 and 0 < len(result.stdout) <= 65536,
                "independent settlement check rejected")
        data = budget.parse(result.stdout)
        pins = budget.parse(p.read_bytes())
        require(data["backend"] == budget.BACKEND and data["both_histories_replayed"] is True
                and data["ledger_authority"] is False and data["succinct"] is False,
                "unexpected verifier profile")
        for a, b in (("currency", "currency"), ("source_export", "s5"),
                     ("reservation", "d1"), ("destination_tip", "d2"), ("controller", "controller")):
            require(data[a] == pins[b], "wrong settlement")
        require(all(data["amounts"][k] == pins[k] for k in ("recipient_atoms", "destination_fee_atoms")),
                "amounts outside policy")
        return dict(transport=TAG.decode(), profile=data["backend"], packet_sha256=digest(packet).hex(),
                    packet_bytes=len(packet), uncompressed_bytes=sum(map(len, parts)),
                    inventory_bytes=s.stat().st_size + d.stat().st_size,
                    receiver_requires_pins_and_inventories=True, succinct=False,
                    ledger_authority=False, settlement=data)


def main():
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("verifier", type=Path)
    ap.add_argument("policy", type=Path)
    ap.add_argument("source_inventory", type=Path)
    ap.add_argument("destination_inventory", type=Path)
    ap.add_argument("packet", type=Path)
    ap.add_argument("--create-from", type=Path, help="new output, given a directory of signed histories")
    args = ap.parse_args()
    roots = args.policy, args.source_inventory, args.destination_inventory
    if args.create_from:
        parts = [bounded(args.create_from / name, cap) for name, cap in zip(FILES, LIMITS)]
        packet = encode(context(*roots), parts)
    else:
        packet = bounded(args.packet, WIRE)
    report = replay(args.verifier, *roots, packet)
    if args.create_from:
        with args.packet.open("xb") as output:
            output.write(packet)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"transcript audit failed: {exc}")
