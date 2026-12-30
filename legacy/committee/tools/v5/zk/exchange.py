"""Export one public job or verify and import one untrusted succinct receipt.

The plan and locally installed verifier must be selected by the coordinator.
Workers return receipt bytes only, never executables, rules or trusted journals.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from schedule import private, require, tree

MIB = 1 << 20
MAX_INPUT = 114 + 7 * (1952 + 2 * (32 + 65536 * 32))


def bounded(path, limit):
    require(stat.S_ISREG(path.lstat().st_mode), "expected regular file")
    with path.open("rb") as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit, "invalid file length")
    return data


def dependencies(plan, name):
    private(plan)
    jobs, parents = tree(plan)
    require(name in jobs, "unknown job")
    return [child for child, parent in parents.items() if parent == name]


def pack(plan, receipts, name, out):
    children = dependencies(plan, name)
    if children:
        private(receipts)
    out.mkdir(mode=0o700)
    try:
        work, cache = out / "plan", out / "receipts"
        for path in (work, cache):
            path.mkdir(mode=0o700)
        for job in [name] + children:
            filename = f"{job}.journal"
            (work / filename).write_bytes(bounded(plan / filename, 256))
        for child in children:
            filename = f"{child}.receipt"
            (cache / filename).write_bytes(bounded(receipts / filename, MIB))
        filename = f"{name}.input"
        (work / filename).write_bytes(bounded(plan / filename, MAX_INPUT))
        # The worker uses the manifest to validate job names and dependencies.
        (work / "plan.json").write_bytes(bounded(plan / "plan.json", 4 * MIB))
    except BaseException:
        shutil.rmtree(out)
        raise


def collect(runner, plan, receipts, name, candidate):
    dependencies(plan, name)
    require(runner.is_absolute() and runner.is_file() and os.access(runner, os.X_OK),
            "expected an absolute path to a trusted local verifier")
    require("RISC0_DEV_MODE" not in os.environ, "development mode forbidden")
    receipts.mkdir(mode=0o700, exist_ok=True)
    private(receipts)
    require(not plan.samefile(receipts), "use a separate receipts directory")
    target = receipts / f"{name}.receipt"
    trusted = plan / f"{name}.journal"
    journal = bounded(trusted, 256)
    if journal.startswith(b"RLD-V5-ROSTER-1") and len(journal) == 160:
        prefix, status = b"RLD-V5-ROSTER-1", "ROSTER_VERIFIED"
    elif journal.startswith(b"RLD-V5-RANGE-1") and len(journal) == 231:
        prefix, status = b"RLD-V5-RANGE-1", "RANGE_VERIFIED"
    else:
        raise ValueError("invalid trusted journal")
    data = bounded(candidate, MIB)
    # Verify and publish the exact same private copy. A remote file may change.
    with TemporaryDirectory(dir=receipts) as scratch:
        copy = Path(scratch) / "candidate"
        with copy.open("xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        result = subprocess.run([runner, "verify-root", trusted, copy],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                env=dict(PATH=os.defpath, HOME=scratch, LANG="C"),
                                timeout=120, check=True)
        row = json.loads(result.stdout)
        require(isinstance(row, dict) and row.get("status") == status
                and row.get("ledger_authority") is False
                and row.get("image") == journal[len(prefix):len(prefix) + 32].hex()
                and row.get("journal_sha256") == sha256(journal).hexdigest()
                and row.get("receipt_bytes") == len(data), "verifier output mismatch")
        os.link(copy, target)
        fd = os.open(receipts, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("pack", "collect"):
        p = sub.add_parser(command, allow_abbrev=False)
        p.add_argument("--plan", type=Path, required=True)
        p.add_argument("--receipts", type=Path, required=True)
        p.add_argument("--name", required=True)
        if command == "pack":
            p.add_argument("--out", type=Path, required=True)
        else:
            p.add_argument("--runner", type=Path, required=True)
            p.add_argument("--candidate", type=Path, required=True)
    args = vars(parser.parse_args())
    os.umask(0o077)
    try:
        if args.pop("command") == "pack":
            pack(**args)
        else:
            print(json.dumps(collect(**args)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"V5 exchange failed: {error}")
