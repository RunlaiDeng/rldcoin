"""Build the two balance circuits in a disposable workspace."""
import argparse
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def stage(out):
    if out.exists() or out.is_relative_to(ROOT):
        raise ValueError("use a new directory outside this repo")
    shutil.copytree(HERE.parent / "recursive", out,
                    ignore=shutil.ignore_patterns("target", "__pycache__", ".git"))
    shutil.copyfile(ROOT / "rust-toolchain.toml", out / "rust-toolchain.toml")
    for src, name in (("balance.rs", "src/balance.rs"), ("rld-balance.rs", "src/bin/rld-balance.rs"),
                      ("rld-balance-check.rs", "check/src/bin/rld-balance-check.rs")):
        target = out / name
        target.parent.mkdir(exist_ok=True, parents=True)
        with target.open("xb") as dest:
            dest.write((HERE / src).read_bytes())
    with (out / "src/lib.rs").open("a") as dst:
        dst.write("\npub mod balance;\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    stage(parser.parse_args().out.resolve())
