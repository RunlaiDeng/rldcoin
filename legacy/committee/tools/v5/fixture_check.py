"""Integration check for the exact four-validator public fixture, never real keys."""
import argparse
from dataclasses import replace
from pathlib import Path
import tempfile

from auth import Purpose, Scope, sign
from bench import CONTEXT
from committee import Committee, opening
from fixture import test_key
from inventory import check, digest, inspect, KEYS


def run(directory, workers):
    folders = [directory / str(v) for v in range(4)]
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        cache = base / "cache"
        fresh = inspect(CONTEXT, folders, base, workers=workers, cache=cache)
        missing = next(cache.iterdir())
        missing.unlink()
        resumed = inspect(CONTEXT, folders[::-1], base, workers=workers, cache=cache,
                          expected=fresh.commitment)
        check(resumed.roster == fresh.roster and resumed.cache_hits == 127, "resume mismatch")
        # A modified cached root changes no sorted ID. Only the trusted seal can reject it.
        with missing.open("r+b") as f:
            byte = f.read(1)
            f.seek(0)
            f.write(bytes([byte[0] ^ 1]))
        try:
            inspect(CONTEXT, folders, base, workers=workers, cache=cache, expected=fresh.commitment)
        except ValueError as exc:
            check(str(exc) == "inventory commitment mismatch", "unexpected cache failure")
        else:
            raise ValueError("accepted changed root")

    committee = Committee(CONTEXT, fresh, 100)
    scope = Scope(committee.profile(), CONTEXT.currency, digest(b"test genesis"), CONTEXT.domain,
                  CONTEXT.epoch, 100 + 4096, 0, digest(b"test prev"), digest(b"test commit"))
    controller = replace(scope, sequence=0, pool_index=65535, namespace=digest(b"test controller"))
    for pool, index, purpose, expected in [
            ("native", 4096, Purpose.NATIVE_COMMIT, scope),
            ("controller", 65535, Purpose.CONTROLLER_COMMIT, controller)]:
        members = sorted([opening(d, CONTEXT, pool, index) for d in folders], key=lambda m: m.identity)
        policy = committee.policy(purpose, expected, members)
        start = 128 + index + (KEYS if pool == "controller" else 0)
        votes = sorted(sign(test_key(start + n * 2 * KEYS), policy, expected) for n in range(3))
        check(committee.verify_votes(purpose, expected, members, votes) == 3, "vote count")
    print("Verified 128 shards, 127 cache hits after restart, changed root rejected, "
          "native and controller 3/4 votes checked against 16-level paths.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--workers", type=int, default=4)
    args = p.parse_args()
    run(args.directory, args.workers)
