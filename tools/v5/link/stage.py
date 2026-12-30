"""Compile the two research profiles and link their exact verifier keys."""
from pathlib import Path
import argparse
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def install(dst):
    if dst.exists() or dst.is_relative_to(HERE.parents[2]):
        raise ValueError("use a new build directory outside the checkout")
    def stage(profile, path):
        subprocess.run([sys.executable, "-I", "-B", HERE.parent / profile / "stage.py", path], check=True)
    stage("combined", dst)
    with tempfile.TemporaryDirectory() as tmp:
        member = Path(tmp) / "member"
        stage("membership", member)
        for p in ("Cargo.toml", "Cargo.lock", "check/Cargo.toml"):
            if (dst / p).read_bytes() != (member / p).read_bytes():
                raise ValueError(f"inconsistent dependency graph {p}")
        for p in ("src/membership.rs", "src/bin/rld-path.rs", "check/src/bin/rld-path-check.rs"):
            shutil.copyfile(member / p, dst / p)
    (dst / "src/link").mkdir()
    for name, path in [("opening.rs", "src/link/opening.rs"), ("link.rs", "src/link.rs"),
                       ("rld-link.rs", "src/bin/rld-link.rs"),
                       ("rld-link-check.rs", "check/src/bin/rld-link-check.rs")]:
        shutil.copyfile(HERE / name, dst / path)
    with (dst / "src/lib.rs").open("a") as f:
        f.write("\npub mod membership;\npub mod link;\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    install(p.parse_args().out.resolve())
