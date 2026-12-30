"""Recompute one v5-batched-paths.yml comparison from extracted local artifacts.

The workflow times a single eight-opening batch first, then eight independent
provers sequentially on the same runner. Checksums detect changes relative to
the supplied manifests. They cannot authenticate the runner or the measurements.
No supplied executable is run. Use check_batch.py for proof checks.
"""
import argparse
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import NamedTuple


ORIGINAL = tuple(f"time-{i}" for i in range(8))
BATCH = ("batch.json", "batch-time")
PROGRAMS = ("rld-batched-paths", "rld-path", "rld-path-check", "rld-settlement", "rld-settlement-check")
PROOFS = tuple(f"batched/proof{i}" for i in range(8))
VK = "095f32100d2fd6cfed6274c004433fefca1ad93c1c8fe2d4817a9098e072c77e"
# Exact counts for the checked-in evidence/paired/paths.bin, independently
# reproducible with check_batch.py from all of the original SHA-256 inputs.
COUNTS = dict(paths=8, logical_nodes=128, unique_nodes=56, logical_joins=[64, 32, 16, 8],
              unique_joins=[30, 17, 11, 8], leaves=8, finishes=8, circuit_builds=7,
              local_verifications=264, ledger_authority=False)
SECONDS = rb"((?:0|[1-9][0-9]{0,8})\.[0-9]{2})"
GNU_TIME = re.compile(b" ".join([SECONDS]*3 + [rb"([1-9][0-9]{0,18})\n"]))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path, limit):
    require(not path.is_symlink() and path.is_file(), f"expected regular file {path}")
    with path.open("rb") as stream:
        raw = stream.read(limit+1)
    require(0 < len(raw) <= limit, f"invalid size {path}")
    return raw


def artifact(folder, names):
    require(folder.is_dir() and not folder.is_symlink(), "expected artifact directory")
    expected = {name.split("/")[0] for name in names}
    require({p.name for p in folder.iterdir()} == expected | {"SHA256SUMS"}, "unexpected artifact files")
    if "batched" in expected:
        proofs = folder / "batched"
        require(proofs.is_dir() and not proofs.is_symlink()
                and {f"batched/{p.name}" for p in proofs.iterdir()} == set(PROOFS), "unexpected proof files")
    manifest = read(folder / "SHA256SUMS", 4096)
    checksums = {}
    for line in manifest.splitlines(keepends=True):
        match = re.fullmatch(rb"([0-9a-f]{64})  ([a-z0-9./-]+)\n", line)
        require(match is not None, "malformed SHA256SUMS")
        key = match[2].decode("ascii")
        require(key in names and key not in checksums, "unknown or duplicate manifest entry")
        checksums[key] = match[1].decode("ascii")
    require(checksums.keys() == set(names), "incomplete SHA256SUMS")
    content = {}
    for name in names:  # Never follow paths from the manifest.
        cap = 64 << 20 if name in PROGRAMS else 1 << 20 if name in PROOFS or name == "vk" else 4096
        raw = read(folder / name, cap)
        require(sha256(raw).hexdigest() == checksums[name], f"checksum mismatch {name}")
        if name not in (*PROGRAMS, *PROOFS, "vk"):
            content[name] = raw
    return content, checksums, sha256(manifest).hexdigest()


def counts(raw):
    def unique(entries):
        obj = dict(entries)
        require(len(entries) == len(obj), "duplicate count field")
        return obj

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(json.dumps(obj, sort_keys=True, allow_nan=False) == json.dumps(COUNTS, sort_keys=True),
            "incorrect batch counts or profile")
    return obj


class Measurement(NamedTuple):
    # GNU time reports centiseconds. Keep these integers through all sums.
    wall: int
    user: int
    system: int
    rss: int

    @property
    def cpu(self):
        return self.user + self.system

    def output(self):
        return dict(wall_seconds=self.wall/100, cpu_seconds=self.cpu/100,
                    user_seconds=self.user/100, system_seconds=self.system/100, peak_rss_kib=self.rss)


def parse_time(raw):
    match = GNU_TIME.fullmatch(raw)
    require(match is not None, "expected one GNU time line: %e %U %S %M")
    wall, user, system = [int(x.replace(b".", b"")) for x in match.groups()[:3]]
    rss = int(match[4])
    require(wall > 0 and user > 0 and rss < 2**63, "invalid time or RSS")
    return Measurement(wall, user, system, rss)


def reduction(old, new):
    return float(round(Decimal(100*(old-new)) / old, 5))


def report(timing, kit=None):
    data, _, timing_id = artifact(timing, (*BATCH, *ORIGINAL))
    verified_counts = counts(data["batch.json"])
    kit_id = None
    if kit is not None:
        other, hashes, kit_id = artifact(kit, (*BATCH, *PROGRAMS, "vk", *PROOFS))
        require(hashes["vk"] == VK, "incorrect membership key")
        require(len({hashes[name] for name in PROOFS}) == 8, "duplicate membership proofs")
        require(all(other[key] == data[key] for key in BATCH), "different batch results in kit and timing")
    rows = [parse_time(data[name]) for name in ORIGINAL]
    before = Measurement(sum(t.wall for t in rows), sum(t.user for t in rows),
                         sum(t.system for t in rows), max(t.rss for t in rows))
    after = parse_time(data["batch-time"])
    require(before.wall + after.wall <= 48*60*100, "exceeds workflow job timeout")
    return dict(
        scope="Generation of eight membership proofs including internal checks only",
        workflow="v5-batched-paths.yml", workflow_order="one batch, then eight sequential original processes",
        same_runner_by_workflow=True, paired_runs=1, timing_provenance_authenticated=False,
        timing_manifest_sha256=timing_id, kit_manifest_sha256=kit_id, kit_compared=kit is not None,
        counts=verified_counts, original_paths=[dict(position=i, **r.output()) for i, r in enumerate(rows)],
        original=before.output(), batched=after.output(),
        membership_cpu_reduction_percent=reduction(before.cpu, after.cpu),
        membership_wall_reduction_percent=reduction(before.wall, after.wall),
        membership_peak_rss_reduction_percent=reduction(before.rss, after.rss),
        peak_rss_rule="maximum across sequential processes",
        notice="External verification, balances, joint aggregation and ledger replay are outside these timings. "
               "This single comparison cannot establish the 80% full-proof cost target.",
        proofs_verified_here=False, full_proof_cost_evaluated=False,
        full_proof_cost_reduction_percent=None, ledger_authority=False,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("timing", type=Path, help="extracted batch-timing directory")
    cli.add_argument("--kit", type=Path, help="also check the corresponding extracted batch-kit")
    args = cli.parse_args()
    try:
        print(json.dumps(report(args.timing, args.kit), indent=2))
    except (OSError, ValueError, RecursionError) as error:
        cli.exit(1, f"membership timing rejected: {error}\n")
