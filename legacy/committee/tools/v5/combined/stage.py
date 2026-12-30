"""Build only the 2,048-order bridge with its own key, tag and executables."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
V5 = HERE.parent
TAG = "RLD-V5-BRIDGE-2048-1"


def replace(path, old, new, count=1):
    src = path.read_text()
    if src.count(old) != count:
        raise ValueError(f"review changed input {path.name}: {old}")
    path.write_text(src.replace(old, new))


def stage(out):
    if out.exists() or out.is_relative_to(V5.parents[1]):
        raise ValueError("use a new temporary directory outside the checkout")
    subprocess.run([sys.executable, "-I", "-B", V5 / "bridge/install.py", out], check=True)
    with tempfile.TemporaryDirectory() as temp:
        shard = Path(temp) / "shards"
        subprocess.run([sys.executable, "-I", "-B", V5 / "shards/stage.py", shard], check=True)
        for path in ("Cargo.toml", "Cargo.lock", "check/Cargo.toml", "src/aggregate.rs"):
            if (out / path).read_bytes() != (shard / path).read_bytes():
                raise ValueError(f"incompatible workspace {path}")
        gen = out / "src/generate.rs"
        replace(gen, "\nfn finish(\n", "\npub(crate) fn finish(\n")
        if gen.read_bytes() != (shard / "src/generate.rs").read_bytes():
            raise ValueError("incompatible child fold")
        for name in ("src/shards.rs", "src/bin/rld-shards.rs"):
            with (out / name).open("xb") as f:
                f.write((shard / name).read_bytes())
    with (out / "src/lib.rs").open("a") as f:
        f.write("\npub mod shards;\n")
    bridge = out / "src/bridge.rs"
    replace(bridge, "parse_key(super::key(n)?, 24)?", "parse_key(super::shards::key(2048, n)?, 24)?")
    replace(bridge, 'b"RLD-V5-BRIDGE-1"', f'b"{TAG}"')
    prover, checker = out / "src/bin/rld-bridge.rs", out / "check/src/bin/rld-bridge-check.rs"
    replace(prover, "rld-bridge key", "rld-combined key")
    replace(checker, "RLD-V5-BRIDGE-1", TAG, 2)
    replace(checker, "rld-bridge-check", "rld-combined-check")
    prover.rename(prover.with_name("rld-combined.rs"))
    checker.rename(checker.with_name("rld-combined-check.rs"))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    stage(p.parse_args().out.resolve())
