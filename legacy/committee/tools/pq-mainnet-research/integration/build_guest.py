#!/usr/bin/env python3
"""Optional research guest user-ELF compilation, not A01 or receipt validation."""
import argparse
import os
import pathlib
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("--worktree", required=True, type=pathlib.Path)
parser.add_argument("--guest-rustc", required=True, type=pathlib.Path)
args = parser.parse_args()
work = args.worktree.resolve()
rustc = args.guest_rustc.resolve()
# The caller must have extracted the upstream archive only after comparing its
# SHA-256 against the upstream published hash. Version checks are not provenance.
if (work / ".git").exists() or not (work / "crates/protocol/src/pq_guest.rs").is_file():
    parser.error("expected only a disposable isolated workspace created by prepare.py")
vv = subprocess.check_output([str(rustc), "-vV"], text=True)
if "release: 1.88.0" not in vv:
    parser.error("the reviewed guest toolchain baseline is 1.88.0")
target = "riscv32im-risc0-zkvm-elf"
subprocess.run([str(rustc), "--print", "target-libdir", "--target", target], check=True)
# Keep source selection local and fixed; do not inherit flags, wrappers or
# alternative server settings. These are the upstream v3.0.6 flags for user ELF.
env = dict(os.environ)
for label in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
              "RISC0_DEV_MODE", "RISC0_FEATURE_bigint2"):
    env.pop(label, None)
env["RUSTC"] = str(rustc)
env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join((
    "-C", "passes=lower-atomic", "-C", "link-arg=-Ttext=0x00200800", "-C",
    "link-arg=--fatal-warnings", "-C", "panic=abort", "--cfg", 'getrandom_backend="custom"',
))
subprocess.run([
    "cargo", "build", "--release", "--locked", "--target", target,
    "-p", "rld-protocol", "--features", "fixture-guest", "--bin", "pq-local-fixture-guest",
], cwd=work, env=env, check=True)
