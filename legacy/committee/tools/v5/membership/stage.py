"""Assemble the epoch-zero membership experiment using the existing locked primitives."""
from pathlib import Path
import shutil
import argparse

HERE = Path(__file__).resolve().parent


def install(dst):
    if dst.exists() or dst.is_relative_to(HERE.parents[2]):
        raise ValueError("new build directory outside checkout required")
    shutil.copytree(HERE.parent / "recursive", dst,
                    ignore=shutil.ignore_patterns("target", "__pycache__", ".git"))
    with (dst / "src/lib.rs").open("a") as f:
        f.write("\npub mod membership;\n")
    with (dst / "src/membership.rs").open("x") as f:
        f.write((HERE.parent / "bridge/journal.rs").read_text())
        f.write("\n" + (HERE / "merkle.rs").read_text())
    for name, target in [("rld-path.rs", "src/bin/rld-path.rs"),
                         ("rld-path-check.rs", "check/src/bin/rld-path-check.rs")]:
        t = dst / target
        t.parent.mkdir(parents=True, exist_ok=True)
        with t.open("xb") as f:
            f.write((HERE / name).read_bytes())


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    install(p.parse_args().out.resolve())
