"""Add an opt-in ORDER-2 leaf circuit to a fresh copy of the locked workspace."""
import argparse
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def stage(out):
    out = out.resolve()
    if out.exists() or out.is_relative_to(ROOT):
        raise ValueError("expected a new build directory outside the repository")
    shutil.copytree(HERE.parent / "recursive", out,
                    ignore=shutil.ignore_patterns("target", "__pycache__", ".git"))
    src = out / "src"
    gen = src / "generate.rs"
    text = gen.read_text()
    if text.count("\nfn finish(\n") != 1:
        raise ValueError("review recursive aggregation before staging")
    gen.write_text(text.replace("\nfn finish(\n", "\npub(crate) fn finish(\n"))
    for source, target in [("shards.rs", src / "shards.rs"),
                           ("rld-shards.rs", src / "bin/rld-shards.rs")]:
        with target.open("xb") as f:
            f.write((HERE / source).read_bytes())
    with (src / "lib.rs").open("a") as f:
        f.write("\npub mod shards;\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    stage(p.parse_args().out)
