"""Check source and lockfile identity for a locally staged, reviewed research profile.

This detects build drift. It does not evaluate the quantum security of a proof system.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import tomllib

HERE = Path(__file__).resolve().parent
NATIVE_LOCK = "b22ddacef5393ce4382f2036ff77e15ae7cae84d13293208ffe58607cb6ab9fe"
CIRCUIT_LOCK = "c5044f16b78e628f18272a3ba30113b823e49f04e1433a51d482a3a7e0e547df"
NATIVE = "rld-v5-ml-dsa-65-segmented-replay-1"
SCHEME = "RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"
REVIEWED = {
    "single-copy": ("251f409af4e509fb4fd5f9deb95cb96d072146bb1bb535a82ff3385771b7bf15",
                    "rld-v5-ml-dsa-65-single-copy-1"),
    "import": ("3092d39ed9c915927c2dd39b66607456c5a09281e184b5a85ca76db52172b219",
               "rld-v5-ml-dsa-65-import-replay-1"),
    "controller": ("ce621172b7219be46c18900be88b28e70da1c8d738e236dc080402535f28aa13",
                   "rld-v5-ml-dsa-65-controller-replay-1"),
    "replay": ("2582d89057bcce8a816878389bafc5ff9efb4267a99c110f48056cc5989ac82e", NATIVE),
    "checkpoint": ("4c5e82d8018f3864513cce5e6ebcc876d6345de54fc66a94f3aaad099c8f57fc", NATIVE),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def check(root, which):
    expected, backend = REVIEWED[which]
    root = root.resolve(strict=True)
    spec = json.loads((root / "spec/EXECUTABLE_PROFILE.json").read_bytes())
    require(spec["format"] == "RLD-V5-RESEARCH-REPLAY-1" and spec["succinct"] is False
            and spec["signature_scheme"] == SCHEME and spec["source_digest"] == expected,
            "wrong or unreviewed research profile")
    h = sha256()
    prior = ""
    for entry in spec["source_files"]:
        name = entry["path"]
        file = root / name
        require(name > prior and not Path(name).is_absolute() and str(Path(name)) == name and file.is_relative_to(root)
                and file == file.resolve(strict=True) and file.is_file(), "unexpected path")
        prior = name
        data = file.read_bytes()
        require(sha256(data).hexdigest() == entry["sha256"], f"source changed in {name}")
        for part in (name.encode(), data):
            h.update(len(part).to_bytes(8, "big"))
            h.update(part)
    require(h.hexdigest() == expected, "unrecognized sources")
    ids = {field: sha256(backend.encode() + b"/" + field.encode() + h.digest()).hexdigest()
           for field in ("native_image", "controller_image", "control_root", "verifier_parameters")}
    require(spec["proof_profile"] == dict(backend=backend, **ids), "incorrect replay IDs")
    crates = {}
    for label, lock in (("host", root / "Cargo.lock"), ("circuits", HERE / "recursive/Cargo.lock")):
        raw = lock.read_bytes()
        if label == "host":
            require(sha256(raw).hexdigest() == NATIVE_LOCK, "unrecognized native dependency graph")
        else:
            require(sha256(raw).hexdigest() == CIRCUIT_LOCK, "unrecognized circuit dependencies")
        packages = tomllib.loads(raw.decode())["package"]
        names = [p["name"] for p in packages]
        require(not any(name.startswith(("risc0", "risc-zero", "ed25519", "rld-prover", "r0vm"))
                        for name in names), "legacy proof or signature dependency")
        selected = {"libcrux-ml-dsa": "0.0.13", "aws-lc-rs": "1.18.2", "rustls": "0.23.46"} if label == "host" else {
            "qp-plonky2": "2.0.0", "qp-plonky2-verifier": "2.0.0"}
        for name, version in selected.items():
            require([p["version"] for p in packages if p["name"] == name] == [version],
                    f"review dependency {name}")
        crates[label] = dict(packages=len(packages), selected=selected,
                             lock_sha256=sha256(raw).hexdigest())
    return dict(profile=which, backend=backend, source_digest=expected,
                bound_files=len(spec["source_files"]), graphs=crates,
                signature_scheme=SCHEME, full_quantum_security_assessed=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage", type=Path)
    p.add_argument("profile", choices=REVIEWED)
    args = p.parse_args()
    print(json.dumps(check(args.stage, args.profile), indent=2))
