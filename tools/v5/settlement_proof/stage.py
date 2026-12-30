"""Build the joint verifier independently from the pinned V5 circuit sources."""
from pathlib import Path
from shutil import copyfile
import sys

HERE = Path(__file__).resolve().parent
V5 = HERE.parent
sys.path.insert(0, str(V5))
from membership import stage as member


def install(out):
    member.install(out)
    copyfile(V5.parents[1] / "rust-toolchain.toml", out / "rust-toolchain.toml")
    for source in (V5 / "dual_balance/balance.rs", HERE / "joint.rs"):
        copyfile(source, out / "src" / source.name)
    with (out / "src/lib.rs").open("a") as f:
        f.write("\npub mod balance;\npub mod joint;\n")
    copyfile(HERE / "rld-settlement.rs", out / "src/bin/rld-settlement.rs")
    copyfile(HERE / "rld-settlement-check.rs", out / "check/src/bin/rld-settlement-check.rs")


if __name__ == "__main__":
    install(Path(sys.argv[1]).resolve())
