"""Random-access public Merkle paths for an independently admitted V5 committee.

The files are expendable, untrusted acceleration data. They never supply a root,
an identity or an admission decision. Keep the public inventory for cold replay.
"""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

from auth import PUBLIC_BYTES, key_id, validate_public
from committee import Member
from inventory import (KEYS, SHARD, SHARDS, RAW, POOLS, check, fixed_id, leaf, node,
                       read_exact, verify_member)

# One-based binary heap: root 1 comes from the committee, leaves KEYS..2*KEYS-1.
TREE_BYTES = (2 * KEYS - 2) * 32


def _sources(committee, folders):
    rows = committee.inventory.roster
    n = len(rows)
    check(1 <= n <= 127 and n % 3 == 1 and len(folders) == n, "validator count")
    by_id = {}
    for folder in map(Path, folders):
        public = read_exact(folder / "identity", PUBLIC_BYTES)
        validate_public(public)
        by_id[key_id(public)] = folder
    check(len(by_id) == n and tuple(sorted(by_id)) == tuple(row[0] for row in rows),
          "public folders differ from admitted roster")
    return tuple((identity, by_id[identity], fixed_id(native), fixed_id(controller))
                 for identity, native, controller in rows)


def _write_subtree(target, first, level):
    """Store all nodes below the subtree root, a contiguous level at a time."""
    while len(level) > 1:
        target.seek((first - 2) * 32)
        target.write(b"".join(level))
        level = [node(a, b) for a, b in zip(level[::2], level[1::2], strict=True)]
        first >>= 1
    return level[0]


def _tree(job):
    source, pool, prefix, destination, expected = job
    with destination.open("xb") as target:
        roots = []
        for shard in range(SHARDS):
            raw = read_exact(source / f"{pool}-{shard:02}", RAW)
            first = shard * SHARD
            level = []
            for pos in range(SHARD):
                start = pos * PUBLIC_BYTES
                kid = key_id(raw[start:start + PUBLIC_BYTES])
                level.append(leaf(prefix, first + pos, kid))
            del raw
            roots.append(_write_subtree(target, KEYS + first, level))
        root = _write_subtree(target, SHARDS, roots)
        check(root == expected and target.seek(0, 2) == TREE_BYTES, "index root or size")


def _file(directory, identity, pool):
    return directory / f"{identity.hex()}-{pool}"


def build(committee, folders, directory, *, workers=1):
    """Index both pools once after inventory.inspect(). Never replace an old index."""
    check(type(workers) is int and 1 <= workers <= 8, "CPU worker count")
    directory = Path(directory)
    if directory.exists():
        raise FileExistsError(directory)
    sources = _sources(committee, folders)
    with TemporaryDirectory(dir=directory.parent) as tmp:
        trees = Path(tmp) / "trees"
        trees.mkdir(mode=0o700)
        jobs = [(source, pool, committee.context.prefix(identity, pool),
                 _file(trees, identity, pool), expected)
                for identity, source, native, controller in sources
                for pool, expected in zip(POOLS, (native, controller), strict=True)]
        with ProcessPoolExecutor(workers) as executor:
            list(executor.map(_tree, jobs))
        directory.mkdir(mode=0o700)
        trees.rename(directory / "trees")


class Index:
    """Read one raw public key and 16 siblings per validator, checking each path."""

    def __init__(self, committee, folders, directory):
        self.committee = committee
        self.sources = _sources(committee, folders)
        self.trees = Path(directory) / "trees"

    def openings(self, pool, index):
        check(pool in POOLS, "unknown pool")
        check(type(index) is int and 0 <= index < KEYS, "pool position")
        shard, pos = divmod(index, SHARD)
        members = []
        for identity, source, native, controller in self.sources:
            with (source / f"{pool}-{shard:02}").open("rb", buffering=0) as raw:
                check(raw.seek(0, 2) == RAW, "shard size")
                raw.seek(pos * PUBLIC_BYTES)
                public = raw.read(PUBLIC_BYTES)
            with _file(self.trees, identity, pool).open("rb", buffering=0) as tree:
                check(tree.seek(0, 2) == TREE_BYTES, "index size")
                siblings = []
                cursor = KEYS + index
                while cursor > 1:
                    tree.seek(((cursor ^ 1) - 2) * 32)
                    siblings.append(tree.read(32))
                    cursor >>= 1
            path = tuple(siblings)
            root = native if pool == "native" else controller
            verify_member(self.committee.context, identity, pool, root, index, public, path)
            members.append(Member(identity, public, path))
        return tuple(members)
