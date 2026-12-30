"""Verify or explicitly regenerate the source-bound native V5 research profile."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / "spec/EXECUTABLE_PROFILE.json"
BACKEND = "rld-v5-ml-dsa-65-segmented-replay-1"
SCHEME = "RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"
SUITE = "RLD-V5-RESEARCH-REPLAY-1"
CRATES = ("protocol", "node", "cli")


def profile():
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    members = {"crates/" + name for name in CRATES}
    if any(set(manifest["workspace"][group]) != members for group in ("members", "default-members")):
        raise ValueError("unexpected workspace members")
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    names = {p["name"] for p in packages}
    if any(name.startswith(("risc0", "risc-zero", "r0vm", "ed25519", "curve25519-dalek"))
           or name in {"rld-prover", "rld-methods"} for name in names):
        raise ValueError("legacy dependency in the native workspace")
    if not {"libcrux-ml-dsa", "aws-lc-rs", "rustls", "rld-protocol", "rld-node", "rld"} <= names:
        raise ValueError("missing V5 runtime dependencies")
    files = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "methods/binding.rs", "crates/node/build.rs"]
    for crate in CRATES:
        files.append(f"crates/{crate}/Cargo.toml")
        files.extend(p.relative_to(ROOT).as_posix() for p in (ROOT / "crates" / crate / "src").rglob("*.rs"))
    digest = sha256()
    inventory = []
    for name in sorted(files):
        path = ROOT / name
        if path.resolve(strict=True) != path:
            raise ValueError(f"linked input: {name}")
        raw = path.read_bytes()
        inventory.append({"path": name, "sha256": sha256(raw).hexdigest()})
        for chunk in (name.encode(), raw):
            digest.update(len(chunk).to_bytes(8, "big"))
            digest.update(chunk)
    # These are distinct replay identifiers, never compact proof verification keys.
    proof = {"backend": BACKEND}
    for key in ("native_image", "controller_image", "control_root", "verifier_parameters"):
        proof[key] = sha256(f"{BACKEND}/{key}".encode() + digest.digest()).hexdigest()
    return dict(format=SUITE, source_digest=digest.hexdigest(), source_files=inventory,
                proof_profile=proof, succinct=False, signature_scheme=SCHEME)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--write", action="store_true", help="create a new research binding for review")
    result = profile()
    data = (json.dumps(result, indent=2) + "\n").encode()
    if cli.parse_args().write:
        PIN.write_bytes(data)
    if PIN.read_bytes() != data:
        cli.error("native V5 binding mismatch. Review the source and dependency changes first.")
    print(result["source_digest"])
