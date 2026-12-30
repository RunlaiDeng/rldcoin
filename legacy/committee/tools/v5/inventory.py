"""Host-only V5 inventory. No receipt or authorization is produced here.

An expected digest must come from a prior full independent check, never the
worker or its cache. The digest commits to raw shards AND their ordered Merkle
roots AND the sorted identifiers used in the global check. Reuse never skips
reading the public input or merging across all roles and validators.
"""
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from hashlib import sha256
import heapq
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory, NamedTemporaryFile

from auth import PUBLIC_BYTES, validate_public, key_id

SHARD = 4096
SHARDS = 16
KEYS = SHARD * SHARDS
RAW = SHARD * PUBLIC_BYTES
RUN = SHARD * 32
POOLS = ("native", "controller")
PROFILE = sha256(b"RLD-V5-HOST-INVENTORY-1/ML-DSA-65/SHA-256/4096/65536").digest()


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).digest()


def fixed_id(value):
    check(type(value) is bytes and len(value) == 32 and any(value), "invalid identifier")
    return value


def uint64(value):
    check(type(value) is int and 0 <= value < 2**64, "epoch")
    return value.to_bytes(8, "big")


@dataclass(frozen=True)
class Context:
    currency: bytes
    domain: bytes
    epoch: int
    pool_epoch: int

    def prefix(self, identity, pool):
        check(pool in POOLS, "unknown pool")
        epoch = self.epoch if pool == "native" else self.pool_epoch
        return (PROFILE + fixed_id(self.currency) + fixed_id(self.domain)
                + fixed_id(identity) + bytes([POOLS.index(pool)]) + uint64(epoch))


def read_exact(path, size):
    with path.open("rb") as f:
        data = f.read(size + 1)
    check(len(data) == size, "incorrect file length")
    return data


def node(left, right):
    return digest(b"RLD-V5-NODE" + left + right)


def leaf(prefix, index, kid):
    check(type(index) is int and 0 <= index < KEYS, "key index")
    return digest(b"RLD-V5-LEAF" + prefix + index.to_bytes(4, "big") + kid)


def fold(level, index=None):
    """Optionally collect the ordered authentication path for one position."""
    n = len(level)
    check(n > 0 and n & (n - 1) == 0, "incomplete tree")
    check(index is None or 0 <= index < n, "tree position")
    path = []
    while len(level) > 1:
        if index is not None:
            path.append(level[index ^ 1])
            index >>= 1
        level = [node(a, b) for a, b in zip(level[::2], level[1::2])]
    return level[0], tuple(path)


def verify_member(context, identity, pool, root, index, public, path):
    """The caller supplies the expected roster root, role and absolute index."""
    check(len(path) == 16, "key path depth")
    validate_public(public)
    value = leaf(context.prefix(identity, pool), index, key_id(public))
    for other in path:
        fixed_id(other)
        value = node(other, value) if index & 1 else node(value, other)
        index >>= 1
    check(value == fixed_id(root), "pool membership")


def evaluate(data, prefix, shard, offset=None):
    check(len(data) == RAW and type(shard) is int and 0 <= shard < SHARDS, "shard size or index")
    ids = []
    for i in range(0, RAW, PUBLIC_BYTES):
        public = data[i:i+PUBLIC_BYTES]
        validate_public(public)
        ids.append(key_id(public))
    level = [leaf(prefix, shard * SHARD + i, kid) for i, kid in enumerate(ids)]
    root, path = fold(level, offset)
    ids.sort()
    check(all(a < b for a, b in zip(ids, ids[1:])), "duplicate shard key")
    return root, b"".join(ids), path


def process_shard(job):
    path, prefix, shard, cache, reuse = job
    data = read_exact(path, RAW)
    stamp = digest(b"RLD-V5-SHARD" + prefix + bytes([shard]) + digest(data))
    entry = cache / stamp.hex() if cache else None
    hit = reuse and entry is not None and entry.is_file()
    if hit:
        saved = read_exact(entry, 32 + RUN)
        root, run = saved[:32], saved[32:]
    else:
        root, run, _ = evaluate(data, prefix, shard)
        if entry is not None:
            with NamedTemporaryFile(dir=cache, delete=False) as temp:
                temp.write(root + run)
            Path(temp.name).replace(entry)
    return root, run, digest(stamp + root + digest(run)), hit


def entries(data):
    for i in range(0, len(data), 32):
        yield data[i:i+32]


def unique(streams, expected):
    previous = b""
    count = 0
    for item in heapq.merge(*streams):
        check(len(item) == 32 and item > previous, "shared or unsorted signing key")
        previous = item
        count += 1
        yield item
    check(count == expected, "incomplete inventory")


def stored_run(path, expected):
    h = sha256()
    with path.open("rb") as f:
        for _ in range(2 * KEYS + 1):
            value = f.read(32)
            check(len(value) == 32, "short sorted run")
            h.update(value)
            yield value
        check(not f.read(1) and h.digest() == expected, "changed sorted run")


@dataclass(frozen=True)
class Inventory:
    commitment: bytes
    # Each row contains identity, native root, controller root, in identity order.
    roster: tuple
    cache_hits: int


def inspect(context, folders, scratch, *, workers=1, cache=None, expected=None,
            max_temp_bytes=2**30):
    """Check all pools. Folders are a complete, trusted list of local inputs.

    Workers are local child processes. A cold pass ignores existing cache data.
    A repeated pass accepts cached outputs ONLY under an independently retained
    inventory commitment. The scratch budget covers new file payloads for this run.
    """
    n = len(folders)
    check(1 <= n <= 127 and n % 3 == 1, "validator count")
    check(type(workers) is int and 1 <= workers <= 8, "CPU worker count")
    if expected is not None:
        fixed_id(expected)
    required = n * (2 * KEYS + 1) * 32
    cache_bytes = n * 2 * SHARDS * (RUN + 32) if cache else 0
    check(required + cache_bytes <= max_temp_bytes, "temporary data budget")
    check(shutil.disk_usage(scratch).free >= required + cache_bytes, "scratch space")
    if cache is not None:
        cache.mkdir(mode=0o700, exist_ok=True)
        check(shutil.disk_usage(cache).free >= cache_bytes, "cache space")
    sources = []
    for folder in folders:
        public = read_exact(folder / "identity", PUBLIC_BYTES)
        validate_public(public)
        sources.append((key_id(public), folder))
    check(len(set(k for k, _ in sources)) == n, "duplicate identity")
    transcript = sha256(b"RLD-V5-INVENTORY" + PROFILE + bytes([n]))
    roster, streams, hits = [], [], 0
    with TemporaryDirectory(dir=scratch) as tmp, ProcessPoolExecutor(workers) as executor:
        for identity, folder in sorted(sources):
            transcript.update(identity)
            row = [identity]
            streams_here = [iter([identity])]
            for pool in POOLS:
                prefix = context.prefix(identity, pool)
                jobs = [(folder / f"{pool}-{i:02}", prefix, i, cache, expected is not None)
                        for i in range(SHARDS)]
                roots = []
                # map returns in absolute shard order regardless of completion order.
                for root, run, seal, reused in executor.map(process_shard, jobs):
                    roots.append(root)
                    streams_here.append(entries(run))
                    transcript.update(seal)
                    hits += reused
                check(len(roots) == SHARDS, "missing shard")
                row.append(fold(roots)[0])
            roster.append(tuple(row))
            path = Path(tmp) / identity.hex()
            h = sha256()
            with path.open("xb") as f:
                for value in unique(streams_here, 2 * KEYS + 1):
                    h.update(value)
                    f.write(value)
            streams.append(stored_run(path, h.digest()))
        # Exhaust every run, including its integrity check. Memory stays bounded
        # by one validator's sorted runs, the merge heap and local workers.
        for _ in unique(streams, n * (2 * KEYS + 1)):
            pass
        commitment = transcript.digest()
        check(expected is None or commitment == expected, "inventory commitment mismatch")
        return Inventory(commitment, tuple(roster), hits)
