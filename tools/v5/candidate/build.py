"""Build the VM-free Linux client and node. Run from the exported source tree."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
# Covers the build scripts, manifests, all Rust sources, local checks and both
# reviewed locks, including files not covered by the protocol's source digest.
TREE_SHA256 = "f1bc895f60a62462e4457a032583f930fa41b56bbba01de4fe5f5ee654115c03"


def tree_digest(root):
    digest = sha256()
    for directory, dirs, files in os.walk(root):
        path = Path(directory)
        if any((path / name).is_symlink() for name in dirs + files):
            raise ValueError("symlinks not allowed in source tree")
        if path == root:
            if "target" in dirs:
                dirs.remove("target")
            files.remove("build.py")
        dirs.sort()
        for name in sorted(files):
            item = path / name
            if not item.is_file():
                raise ValueError(f"unexpected entry {item}")
            for part in (item.relative_to(root).as_posix().encode(), item.read_bytes()):
                digest.update(len(part).to_bytes(8, "big"))
                digest.update(part)
    return digest.hexdigest()


def validate(root):
    actual = tree_digest(root)
    if actual != TREE_SHA256:
        raise ValueError(f"unexpected source tree digest {actual}")
    sys.path.insert(0, str(root / "tools/v5"))
    from profile_check import check
    return dict(check(root, "replay"), tree_sha256=actual, succinct=False)


def defaults(binary, root):
    """Check exact CLI outcomes, without opening a ledger or relying on a port."""
    expected = json.loads((root / "spec/EXECUTABLE_PROFILE.json").read_bytes())
    with tempfile.TemporaryDirectory() as work:
        def command(*args, error=None):
            result = subprocess.run([binary, *args], cwd=work, timeout=15,
                                    env={"PATH": os.defpath}, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True)
            if error is None:
                result.check_returncode()
            elif result.returncode <= 0 or error not in result.stderr or result.stdout:
                raise ValueError(f"unexpected response to {args}: {result.stderr}")
            return result.stdout

        command(error="Usage: rld <COMMAND>")
        command("node", error="Usage: rld node <COMMAND>")
        command("node", "serve", error="--transport-key <TRANSPORT_KEY>")
        if json.loads(command("profile")) != {key: expected[key] for key in
                                              ("source_digest", "proof_profile")}:
            raise ValueError("unexpected client profile")
        if "--transport-key" not in command("node", "serve", "--help"):
            raise ValueError("missing server command")
        command("profile", "--prover", "/bin/false",
                error="external proving disabled in the replay-only host")
        addr = "https://127.0.0.1:1"
        cert = ["--tls-certificate", os.devnull]
        pin = ["--tls-pin", "0" * 64]
        for partial in ([], cert, pin):
            command("node", "status", "--node", addr, *partial, error="requires pinned HTTPS")
        command("node", "status", "--node", addr.replace("https:", "http:"), *cert, *pin,
                error="literal configured HTTPS endpoint required")
        command("node", "status", "--node", addr, *cert, *pin, error="TLS certificate chain bounds")
    return dict(profile_matched=True, external_prover_rejected=True, incomplete_pins_rejected=True,
                plaintext_rejected=True, empty_certificate_rejected=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check-only", action="store_true", help="inspect sources without Cargo")
    group.add_argument("--bin-dir", type=Path, help="test an existing trusted rld instead of building")
    group.add_argument("--offline", action="store_true", help="use only cached Cargo dependencies")
    parser.add_argument("--validators", type=int, choices=[1, 4],
                        help="also exercise a disposable loopback network with zero issuance")
    args = parser.parse_args()
    if args.check_only and args.validators:
        parser.error("network tests require a binary")
    os.umask(0o077)
    result = validate(ROOT)
    if not args.check_only:
        binaries = args.bin_dir
        if binaries is None:
            target = ROOT / "target"
            command = ["cargo", "build", "--release", "--locked", "-p", "rld", "--bin", "rld",
                       "--target-dir", str(target)]
            if args.offline:
                command.append("--offline")
            subprocess.run(command, cwd=ROOT, check=True)
            validate(ROOT)
            binaries = target / "release"
        binaries = binaries.resolve(strict=True)
        binary = binaries / "rld"
        result.update(built_here=args.bin_dir is None, binary_sha256=sha256(binary.read_bytes()).hexdigest(),
                      defaults=defaults(binary, ROOT))
        if args.validators:
            sys.path.insert(0, str(ROOT / "tools/v5/runtime"))
            from smoke import run
            with tempfile.TemporaryDirectory(prefix="rld-candidate-") as work:
                result["network"] = run(Path(work), ROOT, binaries, args.validators,
                                        result["source_digest"], result["backend"])
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
