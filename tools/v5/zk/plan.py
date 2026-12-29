"""Build ordered V5 research jobs and independent journals for a known guest image.

These public fixtures are reproducible. The expected journals are reference
data only. Never use a worker's plan as the verifier's trusted inventory.
"""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from auth import PUBLIC_BYTES, key_id, validate_public
from bench import CONTEXT
from fixture import public_at
from inventory import (KEYS, POOLS, RAW, SHARD, SHARDS, check, digest, entries,
                       evaluate, fixed_id, fold, leaf, read_exact, uint64, unique)


def header(image, context=CONTEXT):
    return (fixed_id(image) + fixed_id(context.currency) + fixed_id(context.domain)
            + uint64(context.epoch) + uint64(context.pool_epoch))


def roster_journal(image, context, roster):
    """Verifier input from an independently selected program, domain and ordered roster."""
    check(len(roster) in (1, 4, 7), "validator count")
    rows = bytearray()
    previous = b""
    for identity, native, controller in roster:
        check(fixed_id(identity) > previous, "validator order")
        rows.extend(identity + fixed_id(native) + fixed_id(controller))
        previous = identity
    return b"RLD-V5-ROSTER-1" + header(image, context) + bytes([len(roster)]) + digest(rows)


def scope(identity, role, start, count):
    check(role in POOLS and type(count) is int and 1 <= count <= KEYS
          and count & (count - 1) == 0 and type(start) is int
          and 0 <= start <= KEYS - count and start % count == 0, "invalid range")
    return fixed_id(identity) + struct.pack(">BII", POOLS.index(role), start, count)


@dataclass(frozen=True)
class Part:
    name: str
    identity: bytes
    role: str
    start: int
    root: bytes
    run: bytes

    @property
    def count(self):
        check(len(self.run) % 32 == 0, "partial ID")
        return len(self.run) // 32

    def journal(self, head):
        return (b"RLD-V5-RANGE-1" + head + scope(self.identity, self.role, self.start, self.count)
                + fixed_id(self.root) + digest(self.run))


class Plan:
    def __init__(self, out, image, context=CONTEXT):
        self.context = context
        self.head = header(image, context)
        self.out = out
        self.jobs = []
        out.mkdir(mode=0o700)

    def emit(self, name, payload, journal, children=()):
        check(re.fullmatch("[a-z0-9_-]+", name), "invalid name")
        for suffix, data in (("input", payload), ("journal", journal)):
            with (self.out / f"{name}.{suffix}").open("xb") as stream:
                stream.write(data)
        self.jobs.append(dict(name=name, children=[child.name for child in children]))

    def raw(self, name, identity, role, start, data, *, indexed=False):
        count, extra = divmod(len(data), PUBLIC_BYTES)
        check(not extra and count <= SHARD, "bad raw input length")
        region = scope(identity, role, start, count)
        prefix = self.context.prefix(identity, role)
        if count == SHARD:
            root, run, _ = evaluate(data, prefix, start // SHARD)
        else:
            ids = []
            for i in range(0, len(data), PUBLIC_BYTES):
                public = data[i:i + PUBLIC_BYTES]
                validate_public(public)
                ids.append(key_id(public))
            root, _ = fold([leaf(prefix, start + i, kid) for i, kid in enumerate(ids)])
            run = b"".join(unique([sorted(ids)], count))
        part = Part(name, identity, role, start, root, run)
        payload = (b"\x04" if indexed else b"\x01") + self.head + region + data
        if indexed:
            order = sorted(range(count), key=lambda i: key_id(
                data[i * PUBLIC_BYTES:(i + 1) * PUBLIC_BYTES]))
            payload += struct.pack(f">{count}H", *order)
        self.emit(name, payload, part.journal(self.head))
        return part

    def merge(self, name, children):
        n = len(children)
        check(n in (2, 4, 8, 16), "bad fanout")
        first = children[0]
        length = first.count
        region = scope(first.identity, first.role, first.start, n * length)
        for i, child in enumerate(children):
            check(child.identity == first.identity and child.role == first.role
                  and child.start == first.start + i * length and child.count == length,
                  "wrong child scope or order")
        root, _ = fold([child.root for child in children])
        run = b"".join(unique([entries(child.run) for child in children], n * length))
        part = Part(name, first.identity, first.role, first.start, root, run)
        payload = (b"\x02" + self.head + region + bytes([n])
                   + b"".join(c.root + c.run for c in children))
        self.emit(name, payload, part.journal(self.head), children)
        return part

    def full(self, pools, n, *, indexed=False):
        check(type(n) is int and n in (1, 4, 7), "validator count")
        sources = []
        for i in range(n):
            folder = pools / str(i)
            public = read_exact(folder / "identity", PUBLIC_BYTES)
            validate_public(public)
            sources.append((key_id(public), public, folder))
        check(len({s[0] for s in sources}) == n, "duplicate identity")
        inputs = bytearray(b"\x03" + self.head + bytes([n]))
        roster = bytearray()
        streams, children = [], []
        for v, (identity, public, folder) in enumerate(sorted(sources)):
            inputs.extend(public)
            roster.extend(identity)
            streams.append(iter([identity]))
            for role in POOLS:
                label = f"v{v}_{role}"
                parts = [self.raw(f"{label}_{i:02}", identity, role, i * SHARD,
                                  read_exact(folder / f"{role}-{i:02}", RAW), indexed=indexed)
                         for i in range(SHARDS)]
                pool = self.merge(label, parts)
                inputs.extend(pool.root)
                inputs.extend(pool.run)
                roster.extend(pool.root)
                streams.append(entries(pool.run))
                children.append(pool)
        # Include validator identity keys and both complete runs. Exhaust the
        # iterator so the count and final duplicate checks always execute.
        for _ in unique(streams, n * (1 + 2 * KEYS)):
            pass
        journal = b"RLD-V5-ROSTER-1" + self.head + bytes([n]) + digest(roster)
        self.emit("roster", inputs, journal, children)


def generate(image, out, mode, pools=None, validators=1):
    check(mode in ("tiny", "shard", "indexed", "full", "full-indexed"), "unknown mode")
    full = mode in ("full", "full-indexed")
    check((full and pools is not None) or
          (not full and pools is None and validators == 1), "invalid fixture options")
    plan = Plan(out, image)
    if full:
        plan.full(pools, validators, indexed=mode == "full-indexed")
    else:
        identity = key_id(public_at(0))
        if mode == "tiny":
            left = plan.raw("left", identity, "native", 0, public_at(128))
            right = plan.raw("right", identity, "native", 1, public_at(129))
            plan.merge("pair", [left, right])
        else:
            data = b"".join(public_at(128 + i) for i in range(SHARD))
            plan.raw("shard", identity, "native", 0, data, indexed=mode == "indexed")
    # An interrupted or rejected build has no complete plan.
    with (out / "plan.json").open("x", encoding="ascii") as stream:
        json.dump(plan.jobs, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Approved guest image ID, 64 hex digits")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--mode", choices=("tiny", "shard", "indexed", "full", "full-indexed"), required=True)
    parser.add_argument("--pools", type=Path, help="Public fixture.py directory, full and full-indexed only")
    parser.add_argument("--validators", choices=(1, 4, 7), type=int, default=1)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-fA-F]{64}", args.image):
        parser.error("expected 64 hex digits")
    try:
        generate(bytes.fromhex(args.image), args.out, args.mode, args.pools, args.validators)
    except (ValueError, OSError) as error:
        parser.error(str(error))
