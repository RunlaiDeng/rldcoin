"""Stage the trace circuit using the same field, hash gates, and locked verifier."""
import argparse
from hashlib import sha256
from pathlib import Path
from shutil import copyfile, copytree, ignore_patterns

HERE = Path(__file__).resolve().parent
V5 = HERE.parent
ROOT = V5.parents[1]
EXPECTED = "24586be830bbcd86eabd8d6f9d80d1203397766864504551c8aee8edfec62147"


def install(out):
    if out.exists() or out.is_relative_to(ROOT):
        raise ValueError("new build path outside repository required")
    key = bytes.fromhex((HERE / "votes.hex").read_text())
    if sha256(key).hexdigest() != EXPECTED:
        raise ValueError("unrecognized VOTES-BALANCE-1 verifier")
    copytree(V5 / "recursive", out, ignore=ignore_patterns("target", ".git", "__pycache__"))
    copyfile(ROOT / "rust-toolchain.toml", out / "rust-toolchain.toml")
    sha, sep, _ = (V5 / "bridge/journal.rs").read_text().partition("pub(super) fn digest(")
    if not sep or "fn compress(" not in sha:
        raise ValueError("expected canonical SHA-256 gates")
    (out / "src/votes.vk").write_bytes(key)
    with (out / "src/ledger.rs").open("x") as file:
        file.write(sha + "\n" + (HERE / "ledger.rs").read_text())
    with (out / "src/lib.rs").open("a") as file:
        file.write("\npub mod ledger;\n")
    for name in ("src/bin/rld-ledger.rs", "check/src/bin/rld-ledger-check.rs"):
        target = out / name
        target.parent.mkdir(exist_ok=True, parents=True)
        copyfile(HERE / target.name, target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    install(parser.parse_args().root.resolve())
