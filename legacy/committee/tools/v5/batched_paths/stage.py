"""Stage the locked joint workspace with an additional batched membership prover."""
import argparse
from pathlib import Path
from shutil import copyfile
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from settlement_proof import stage as settlement


def install(out):
    settlement.install(out)
    folder = out / "src/membership"
    folder.mkdir()
    copyfile(HERE / "batched.rs", folder / "batched.rs")
    with (out / "src/membership.rs").open("a") as module:
        module.write("\npub mod batched;\n")
    copyfile(HERE / "rld-batched-paths.rs", out / "src/bin/rld-batched-paths.rs")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    install(p.parse_args().out.resolve())
