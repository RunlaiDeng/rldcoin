"""Export the pinned V5 S5/D2 import profile or check an extracted source bundle."""
import argparse
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
NAME = "rld-v5-import"
PIN = "3092d39ed9c915927c2dd39b66607456c5a09281e184b5a85ca76db52172b219"
LOCK = "b22ddacef5393ce4382f2036ff77e15ae7cae84d13293208ffe58607cb6ab9fe"
BACKEND = "rld-v5-ml-dsa-65-import-replay-1"
TREE = "376df5b50883fc60ec05e8bc5ed0e087c9cd6c02dd72df053bead43dc951338d"
EXAMPLES = ("verify_pair", "settlement_trial", "session_verify_pair", "session_settlement_trial")
VENDOR_CONFIG = b"""[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"

[net]
offline = true
"""
GUIDE = """# V5 research import replay

Use Linux, Python 3.11+, Rust 1.98.0 and the native compiler tools. Check the
archive SHA-256 against a separately trusted value before extraction. From
the extracted directory run the following commands.

    python3 -I -B check.py
    cargo build --offline --locked --release -p rld-protocol --example verify_pair
    cargo build --offline --locked --release -p rld-protocol --examples
    cargo test --offline --locked --release -p rld-protocol --example verify_pair

The original workspace manifests, dependency lock and profile remain bound
to the import profile. Only four protocol examples are included. The first
two are verify_pair and settlement_trial. The two session_ variants use a
per-invocation cache. They replay full data and do not produce succinct proofs.

For independent replay, set RLD_PUBLIC_INVENTORY and RLD_DESTINATION_INVENTORY
to the two public inventory paths. Supply a separately trusted policy and
the complete public input files to the reference verifier.

    target/release/examples/verify_pair LOCAL_POLICY.json CURRENCY.cbor SOURCE_S5.cbor DESTINATION_D2.cbor

This bundle contains source only. No ledger, wallets, transfer instructions,
inventories, authorities or work search are included.
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as data:
        result = sha256()
        for block in iter(lambda: data.read(1024 * 1024), b""):
            result.update(block)
        return result.hexdigest()


def files(root):
    for folder, dirs, names in os.walk(root):
        base = Path(folder)
        if any((base / name).is_symlink() for name in dirs + names):
            raise ValueError("unexpected symlink")
        if base == root and "target" in dirs:
            dirs.remove("target")
        for name in names:
            path = base / name
            relative = path.relative_to(root).as_posix()
            require(path.is_file() and "\n" not in relative and "\\" not in relative,
                    f"unexpected source entry {relative}")
            yield relative


def manifest(hashes):
    return "".join(f"{hashes[name]}  {name}\n" for name in sorted(hashes)).encode()


def verify_profile(root, hashes):
    spec = json.loads((root / "spec/EXECUTABLE_PROFILE.json").read_bytes())
    require(spec["format"] == "RLD-V5-RESEARCH-REPLAY-1" and spec["succinct"] is False
            and spec["signature_scheme"] == "RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"
            and spec["source_digest"] == PIN, "unexpected import profile")
    h = sha256()
    previous = ""
    for entry in spec["source_files"]:
        name = entry["path"]
        require(name > previous and name in hashes and hashes[name] == entry["sha256"],
                f"bound file mismatch {name}")
        previous = name
        for part in (name.encode(), (root / name).read_bytes()):
            h.update(len(part).to_bytes(8, "big"))
            h.update(part)
    ids = {key: sha256(BACKEND.encode() + b"/" + key.encode() + h.digest()).hexdigest()
           for key in ("native_image", "controller_image", "control_root", "verifier_parameters")}
    require(h.hexdigest() == PIN and spec["proof_profile"] == dict(backend=BACKEND, **ids),
            "wrong import replay IDs")
    require(hashes["Cargo.lock"] == LOCK, "unexpected workspace lock")
    packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
    require(not any(p["name"].startswith(("risc0", "risc-zero", "r0vm", "ed25519", "rld-prover"))
                    for p in packages), "unexpected legacy dependency")
    return {p["name"] + "-" + p["version"]: p["checksum"] for p in packages if "source" in p}


def check_vendor(root, hashes, packages):
    require((root / ".cargo/config.toml").read_bytes() == VENDOR_CONFIG, "vendor config changed")
    expected = set()
    for package, checksum in packages.items():
        prefix = "vendor/" + package + "/"
        info = prefix + ".cargo-checksum.json"
        expected.add(info)
        record = json.loads((root / info).read_bytes())
        require(record["package"] == checksum and record["files"], f"vendor identity {package}")
        for name, value in record["files"].items():
            require(hashes.get(prefix + name) == value and isinstance(value, str),
                    f"vendor content {package}/{name}")
            expected.add(prefix + name)
    require(expected == {name for name in hashes if name.startswith("vendor/")},
            "unexpected vendor inventory")


def check(root, trusted_manifest=None, *, initialize=False):
    root = root.resolve(strict=True)
    hashes = {name: digest(root / name) for name in files(root) if name != "SHA256SUMS"}
    listing = manifest(hashes)
    checksum = sha256(listing).hexdigest()
    if trusted_manifest is not None:
        require(checksum == trusted_manifest, "different trusted manifest digest")
    if not initialize:
        require(listing == (root / "SHA256SUMS").read_bytes(), "bundle manifest mismatch")
    sources = {k: v for k, v in hashes.items()
               if not k.startswith("vendor/") and k not in ("check.py", ".cargo/config.toml")}
    actual = sha256(manifest(sources)).hexdigest()
    require(actual == TREE, f"unexpected import source tree {actual}")
    packages = verify_profile(root, hashes)
    vendored = (root / "vendor").is_dir()
    if vendored:
        check_vendor(root, hashes, packages)
    else:
        require(".cargo/config.toml" not in hashes, "missing vendor directory")
    if initialize:
        with (root / "SHA256SUMS").open("xb") as output:
            output.write(listing)
    return dict(backend=BACKEND, source_digest=PIN, tree_sha256=actual, lock_sha256=LOCK,
                manifest_sha256=checksum, examples=EXAMPLES, succinct=False,
                vendored_packages=len(packages) if vendored else 0, cached_dependencies_required=not vendored)


def prepare(work, *, vendor=False, offline=False):
    # Export-only imports. The bundled check.py uses only the Python standard library.
    sys.path.insert(0, str(HERE))
    sys.path.insert(0, str(HERE.parent / "settlement_trial"))
    import build
    import optimized
    staged = work / "staged"
    require(optimized.assemble(staged)["reference"] == PIN, "unexpected staged profile")
    root = work / NAME
    # Both Cargo.toml and Cargo.lock are part of PIN. Retain all local members
    # required for resolution and their complete Rust modules, but no runtime
    # scripts, node data, integration targets or unrelated Cargo examples.
    paths = {name for name in build.STAGED_FILES if not name.startswith("tools/")}
    demo = "crates/protocol/examples/"
    paths.update(demo + name for name in ("verify_pair.rs", "settlement_trial.rs",
                                          "joint/domains.rs", "joint/trial.rs", "joint/tests.rs"))
    for variant in EXAMPLES[2:]:
        extra = {"app", "session", "main"}
        if variant == "session_settlement_trial":
            extra.update(("joint/domains", "joint/trial"))
        modules = (set(build.MODULES["protocol"].split()) - {"lib"}) | extra
        paths.update(f"{demo}{variant}/{name}.rs" for name in modules)
    for name in sorted(paths):
        source = staged / name
        require(source.is_file() and source.resolve() == source, f"missing import input {name}")
        dest = root / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
    optimized.stage.check(root, "import")
    shutil.copyfile(Path(__file__), root / "check.py")
    (root / "BUILD.md").write_text(GUIDE)
    if vendor:
        cmd = ["cargo", "vendor", "--locked", "--versioned-dirs"]
        if offline:
            cmd.append("--offline")
        subprocess.run([*cmd, "vendor"], cwd=root, stdout=subprocess.DEVNULL, check=True)
        (root / ".cargo").mkdir()
        (root / ".cargo/config.toml").write_bytes(VENDOR_CONFIG)
    return root, check(root, initialize=True)


def archive(root, path):
    with path.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|") as tar:
            for name in sorted(files(root)):
                local = root / name
                entry = tarfile.TarInfo(NAME + "/" + name)
                entry.size = local.stat().st_size
                if name.startswith("vendor/") and local.stat().st_mode & 0o111:
                    entry.mode = 0o755
                with local.open("rb") as data:
                    tar.addfile(entry, data)
    return digest(path)


def export(out, bundle=None, *, vendor=False, offline=False):
    checkout = HERE.parents[2]
    require(not offline or vendor, "--offline is for the Cargo vendor step")
    for path in (out, bundle):
        if path is not None:
            require(not path.exists() and not path.is_symlink()
                    and not path.resolve().is_relative_to(checkout), "use new paths outside the checkout")
    out = out.resolve()
    if bundle:
        require(not bundle.resolve().is_relative_to(out), "archive must be outside the source tree")
    with tempfile.TemporaryDirectory(dir=out.parent) as folder:
        root, result = prepare(Path(folder), vendor=vendor, offline=offline)
        if bundle:
            result["archive_sha256"] = archive(root, bundle)
        root.rename(out)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    if Path(__file__).name == "check.py":
        parser.add_argument("--manifest-sha256", help="digest obtained independently from the publisher")
        args = parser.parse_args()
        report = check(HERE, args.manifest_sha256)
    else:
        parser.add_argument("directory", type=Path)
        parser.add_argument("--archive", type=Path)
        parser.add_argument("--vendor", action="store_true", help="include locked dependencies for offline builds")
        parser.add_argument("--offline", action="store_true", help="vendor exclusively from a populated Cargo cache")
        args = parser.parse_args()
        report = export(args.directory, args.archive, vendor=args.vendor, offline=args.offline)
    print(json.dumps(report, indent=2))
