"""Verify the bundled recursion programs against the v3.2.0 release LFS pointers."""
import hashlib
import os
from pathlib import Path

# https://github.com/risc0/risc0/tree/31f6d18c3aac6032f2d1730f9886af3c2724ad6d/risc0/circuit
ARCHIVES = {
    "risc0-circuit-recursion-zkrs-4.2.0":
        (7863292, "5c3763e1b95a7c734fbee764d7a817044728f7ab4304d87511d7562e981dd70e"),
    "risc0-circuit-recursion-control-zkrs-4.2.0":
        (3072132, "a92366bb39803f7462cb548890eada2ae4555081c71251e9d9212616e9914104"),
}


def main():
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    registry = home / "registry/src/index.crates.io-1949cf8c6b5b557f"
    for package, (size, digest) in ARCHIVES.items():
        path = registry / package / "src/zkrs.tar.xz"
        if (path.stat().st_size != size or
                hashlib.sha256(path.read_bytes()).hexdigest() != digest):
            raise SystemExit(f"Unexpected recursion archive in {package}")
        print(f"{package}  {digest}")


if __name__ == "__main__":
    main()
