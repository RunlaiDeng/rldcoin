"""Stage the economic root circuit using the same field, hash gates, and locked verifier."""
import argparse
from hashlib import sha256
from pathlib import Path
from shutil import copyfile, copytree, ignore_patterns

HERE = Path(__file__).resolve().parent
V5 = HERE.parent
ROOT = V5.parents[1]
EXPECTED = "6786fe507a0984e823256bfc8b7b8140c6640199772659185ab7a721d9544062"


def install(out):
    if out.exists() or out.is_relative_to(ROOT):
        raise ValueError("new build path outside repository required")
    import sys
    sys.path.insert(0,str(HERE))
    from layout import Layout
    key = bytes.fromhex((HERE / "ledger.hex").read_text())
    if sha256(key).hexdigest() != EXPECTED:
        raise ValueError("unrecognized LEDGER-TRACE-1 verifier")
    copytree(V5 / "recursive", out, ignore=ignore_patterns("target", ".git", "__pycache__"))
    copyfile(ROOT / "rust-toolchain.toml", out / "rust-toolchain.toml")
    sha, sep, _ = (V5 / "bridge/journal.rs").read_text().partition("pub(super) fn digest(")
    if not sep or "fn compress(" not in sha:
        raise ValueError("expected canonical SHA-256 gates")
    (out / "src/layout.bin").write_bytes(Layout().encode())
    (out / "src/ledger.vk").write_bytes(key)
    with (out / "src/economic.rs").open("x") as file:
        file.write(sha + "\n" + (HERE / "economic.rs").read_text())
    with (out / "src/lib.rs").open("a") as file:
        file.write("\npub mod economic;\n")
    for name in ("src/bin/rld-economic.rs", "check/src/bin/rld-economic-check.rs"):
        target = out / name
        target.parent.mkdir(exist_ok=True, parents=True)
        copyfile(HERE / target.name, target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    install(parser.parse_args().root.resolve())
