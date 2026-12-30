"""Assemble a private V5 research workspace without modifying the live programs."""
import argparse
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2] / "legacy/v4"


def stage(out):
    out = out.resolve()
    if out.is_relative_to(HERE.parents[2]):
        raise ValueError("choose a fresh directory outside the checkout")
    out.mkdir(mode=0o700)
    for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
        shutil.copyfile(ROOT / name, out / name)
    for name in ("crates", "methods", "spec"):
        shutil.copytree(ROOT / name, out / name,
                        ignore=shutil.ignore_patterns("target", "__pycache__", ".git"))
    protocol = out / "crates/protocol/src"
    shutil.copyfile(HERE / "relation.rs", protocol / "v5_inventory.rs")
    shutil.copyfile(HERE / "tests.rs", protocol / "v5_tests.rs")
    with (protocol / "lib.rs").open("a") as f:
        f.write("\npub mod v5_inventory;\n")
    shutil.copyfile(HERE / "guest.rs", out / "methods/guest/src/bin/native.rs")
    prover = out / "crates/prover"
    (prover / "examples").mkdir(exist_ok=True)
    shutil.copyfile(HERE / "host.rs", prover / "examples/v5.rs")
    # Keep the complete locked dependency graph but build only the client.
    manifest = prover / "Cargo.toml"
    source = manifest.read_text()
    old = '["client", "prove", "disable-dev-mode"]'
    if source.count(old) != 1:
        raise ValueError("unexpected prover features")
    manifest.write_text(source.replace(old, '["client", "disable-dev-mode"]')
                        + '\n[features]\nlab-local = ["risc0-zkvm/prove"]\n')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    stage(parser.parse_args().out)
