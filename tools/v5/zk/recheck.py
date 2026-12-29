"""Independently verify the archived two-key range with a locally built V5 runner."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from exchange import bounded, collect
from plan import check, generate

EVIDENCE = Path(__file__).resolve().parent / "evidence"


def recheck(runner):
    record = json.loads((EVIDENCE / "recursive-range.json").read_bytes())
    check(record["format"] == "RLD-V5-INVENTORY-EXPERIMENT-1", "unexpected record")
    profile = json.loads(subprocess.check_output([runner, "profile"], timeout=30))
    check(profile == record["profile"], "program or verifier changed")
    expected = record["pair"]
    candidate = EVIDENCE / "pair.receipt"
    data = bounded(candidate, 1 << 20)
    check(sha256(data).hexdigest() == expected["receipt_sha256"], "changed receipt")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        # Regenerate the public statement without trusting the returned receipt.
        generate(bytes.fromhex(profile["image"]), root / "plan", "tiny")
        journal = (root / "plan/pair.journal").read_bytes()
        check(sha256(journal).hexdigest() == expected["journal_sha256"], "changed statement")
        result = collect(runner, root / "plan", root / "verified", "pair", candidate)
        check(result["status"] == "RANGE_VERIFIED", "expected a two-key range")
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", type=Path, required=True)
    try:
        print(json.dumps(recheck(parser.parse_args().runner.resolve())))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"V5 reference verification failed: {error}")
