"""Require the signed-history entry point to reject a synthetic arithmetic trace."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
E = HERE.parent / "evidence"


def exercise(tools, host, inventory):
    data = json.loads((E / "combined-524292/result.json").read_text())
    currency, domain, config, tip = data["pins"]
    key = (E / "path-fixtures/controller-65535").read_bytes()[136:168].hex()
    args = [sys.executable, "-I", "-B", HERE / "history.py",
            "--bin-dir", tools, "--host", host, "--inventory", inventory,
            "--certificate", E / "combined-524292/trace",
            "--proof", E / "combined-524292/proof", "--currency", currency,
            "--domain", domain, "--configuration", config, "--tip", tip,
            "--validators", "4", "--steps", "4", "--validator-index", "3",
            "--pool", "1", "--slot", "65535", "--root-key-sha256",
            "f9756d7320761dad612f5d2f58ddbf4daca34de128aae68e56466535338b9098"]
    for commitment, expected in [(key, b"flow_export"), ("01"*32, b"local inventory does not match")]:
        trial = subprocess.run([*args, "--commitment", commitment], capture_output=True, timeout=150)
        if (trial.returncode != 1 or b"panicked" in trial.stderr or b"Traceback" in trial.stderr
                or b"LINK-1 verification failed" not in trial.stderr or expected not in trial.stderr):
            raise RuntimeError(trial.stderr[-600:])
    print("Rejected synthetic payment as history and rejected wrong local key commitment")


if __name__ == "__main__":
    exercise(*sys.argv[1:])
