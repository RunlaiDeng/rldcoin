#!/usr/bin/env python3
"""Build both RISC Zero user ELFs in a fresh, fixed, offline Linux workspace."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import time
import tomllib

REPO = Path(__file__).resolve().parent.parent
# Cargo metadata can vary even when displayed file paths are remapped.
# Use an exclusive physical path. Never adopt or delete an existing directory.
WORK = Path("/tmp/rldcoin-linux-guest-v1")
TARGET = "riscv32im-risc0-zkvm-elf"
REGISTRY = "index.crates.io-1949cf8c6b5b557f"
CARGO_SHA = "ff3022fcbd13b08434ea7afde9a0ef9d5b3f5c17b5fc7a40031be3ee000a6a24"
TOOLCHAIN_SHA = "97a2ef4bf94e693d21213267a172b1e77fdae4b034024243315985f7be8f1eaf"
# Cargo 1.98 cache names, immutable revisions and complete guest-only package sets.
PATCHES = (
    ("curve25519-dalek", "curve25519-dalek-8ee01a0dee562576",
     "385adda1fa3b66d9aaa8b8fcc99ddc324d33ba32",
     (("curve25519-dalek", "4.1.3"), ("curve25519-dalek-derive", "0.1.1"))),
    ("RustCrypto-crypto-bigint", "rustcrypto-crypto-bigint-f5411ce8eb834006",
     "3ab63a6f1048833f7047d5a50532e4a4cc789384", (("crypto-bigint", "0.5.5"),)),
)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def checked_copy(src, dest, expected):
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    if digest(dest) != expected:
        raise ValueError(f"SHA-256 mismatch for {src.name}")


def stage_compiler():
    cargo = os.environ.get("CARGO") or subprocess.check_output(
        ["rustup", "which", "--toolchain", "1.98.0", "cargo"], text=True
    ).strip()
    checked_copy(Path(cargo), WORK / "cargo", CARGO_SHA)
    (WORK / "cargo").chmod(0o700)
    default = Path.home() / ".risc0/toolchains/v1.88.0-rust-x86_64-unknown-linux-gnu"
    toolchain = Path(os.environ.get("RLD_GUEST_TOOLCHAIN", default))
    dest = WORK / "guest"
    shutil.copytree(toolchain, dest, symlinks=True)
    manifest = hashlib.sha256()
    for path in sorted(dest.rglob("*"), key=lambda p: p.as_posix()):
        if path.is_symlink():
            raise ValueError("unexpected link in guest toolchain")
        if path.is_file():
            name = path.relative_to(dest).as_posix()
            manifest.update(f"{digest(path)}  ./{name}\n".encode())
    if manifest.hexdigest() != TOOLCHAIN_SHA:
        raise ValueError("expected the complete official Linux r0.1.88.0 toolchain")


def stage_sources():
    source = WORK / "source"
    names = ["Cargo.toml", "crates/protocol/Cargo.toml", "methods/guest/Cargo.toml",
             "methods/guest/Cargo.lock"]
    for directory in ("crates/protocol/src", "methods/guest/src"):
        names.extend(p.relative_to(REPO) for p in (REPO / directory).rglob("*.rs"))
    for name in names:
        dest = source / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / name, dest)
    return source


def stage_commit(home, cache, rev):
    # Read objects, never Cargo's mutable checkouts, repository config or refs.
    # The fresh shallow boundary limits traversal to the exact reviewed tree.
    objects = (home / "git/db" / cache / "objects").resolve(strict=True)
    dest = WORK / "cargo-home/git/db" / cache
    dest.mkdir(parents=True)
    env = dict(PATH="/usr/bin:/bin", LC_ALL="C", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="", GIT_NO_REPLACE_OBJECTS="1")

    def git(*args, **kwargs):
        return subprocess.run(["git", *args], cwd=dest, check=True,
                              env=kwargs.pop("env", env), **kwargs)

    git("init", "--quiet", "--bare", "--template=", "--initial-branch=locked")
    (dest / "shallow").write_text(rev + "\n", encoding="ascii")
    pack = git("pack-objects", "--revs", "--stdout", "--no-reuse-delta", "--no-reuse-object",
               env=dict(env, GIT_OBJECT_DIRECTORY=str(objects)), input=(rev + "\n").encode(),
               stdout=subprocess.PIPE).stdout
    git("index-pack", "--stdin", "--strict", input=pack, stdout=subprocess.DEVNULL)
    git("update-ref", "refs/heads/locked", rev)
    git("fsck", "--strict", "--full", "--no-reflogs")


def stage_patches(home, packages):
    expected = {}
    for repo, _, rev, crates in PATCHES:
        source = f"git+https://github.com/risc0/{repo}?rev={rev}#{rev}"
        for name, version in crates:
            expected[name] = (version, source)
    pinned = set(expected)
    for package in packages:
        name, source = package["name"], package.get("source", "")
        if name in pinned or source.startswith("git+"):
            if expected.pop(name, None) != (package["version"], source):
                raise ValueError(f"unexpected guest Git dependency: {name}")
    if expected:
        raise ValueError(f"missing guest Git dependencies: {sorted(expected)}")
    for _, cache, rev, _ in PATCHES:
        stage_commit(home, cache, rev)


def stage_registry(source):
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    registry = home / "registry"
    dest = WORK / "cargo-home/registry"
    lock = tomllib.loads((source / "methods/guest/Cargo.lock").read_text())
    stage_patches(home, lock["package"])
    idx = Path("index") / REGISTRY
    (dest / idx).mkdir(parents=True)
    shutil.copyfile(registry / idx / "config.json", dest / idx / "config.json")
    for package in lock["package"]:
        if "source" not in package or package["source"].startswith("git+"):
            continue
        if package["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError("unexpected guest registry")
        name, version = package["name"], package["version"]
        path = Path("cache") / REGISTRY / f"{name}-{version}.crate"
        checked_copy(registry / path, dest / path, package["checksum"])
        # Copy only index entries for the locked crates. Cargo unpacks each
        # checksum-verified archive afresh, never reusing registry/src.
        key = name.lower()
        if len(key) <= 2:
            prefix = str(len(key))
        elif len(key) == 3:
            prefix = "3/" + key[0]
        else:
            prefix = key[:2] + "/" + key[2:4]
        entry = idx / ".cache" / prefix / key
        (dest / entry).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(registry / entry, dest / entry)


def compile_guests(output):
    stage_compiler()
    source = stage_sources()
    stage_registry(source)
    target = WORK / "target"
    for name in ("home", "temp"):
        (WORK / name).mkdir()
    # RISC Zero 3.0.6 flags for non-kernel programs on rustc 1.88.
    flags = ["-Dwarnings", "-C", "passes=lower-atomic", "-C", "link-arg=-Ttext=0x00200800",
             "-C", "link-arg=--fatal-warnings", "-C", "panic=abort",
             "--cfg", 'getrandom_backend="custom"',
             f"--remap-path-prefix={source}=/rld-src",
             f"--remap-path-prefix={WORK}/cargo-home=/rld-cargo",
             f"--remap-path-prefix={target}=/rld-target"]
    env = dict(HOME=str(WORK / "home"), PATH="/usr/bin:/bin",
               TMPDIR=str(WORK / "temp"), LC_ALL="C",
               CARGO_HOME=str(WORK / "cargo-home"), CARGO_NET_OFFLINE="true",
               RUSTC=str(WORK / "guest/bin/rustc"), CARGO_INCREMENTAL="0",
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags),
               CC="/no_risc0_cpp_toolchain_installed_run_rzup_install_cpp",
               CFLAGS_riscv32im_risc0_zkvm_elf="-march=rv32im -nostdlib",
               RISC0_FEATURE_bigint2="")
    command = [str(WORK / "cargo"), "build", "--target", TARGET, "--locked",
               "--offline", "--manifest-path", str(source / "methods/guest/Cargo.toml"),
               "--target-dir", str(target), "--release", "--jobs", "3"]
    result = subprocess.run(command, check=True, cwd=source, env=env)
    output.mkdir(parents=True, exist_ok=True)
    report = {"command": result.args, "flags": flags, "status": result.returncode,
              "cargo_sha256": CARGO_SHA, "toolchain_tree_sha256": TOOLCHAIN_SHA}
    for role in ("native", "controller"):
        path = target / TARGET / "release" / role
        shutil.copyfile(path, output / f"{role}.elf")
        report[role] = digest(path)
    (output / "build.json").write_text(json.dumps(report, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        parser.error("use Linux x86_64 to compile guests or import pinned ELFs on the host")
    if WORK.parent.resolve() != WORK.parent:
        parser.error("canonical parent path is not a real directory")
    # Parallel host profiles can request a build at once. Wait for the
    # previous build to release the name, never consume its files.
    deadline = time.monotonic() + 900
    while True:
        try:
            WORK.mkdir(mode=0o700)
            break
        except FileExistsError:
            if WORK.is_symlink() or not WORK.is_dir() or time.monotonic() >= deadline:
                parser.error(f"{WORK} occupied. Use a clean isolated environment")
            time.sleep(2)
    try:
        compile_guests(args.output.resolve())
    finally:
        shutil.rmtree(WORK)


if __name__ == "__main__":
    main()
