#!/usr/bin/python3 -IB
"""Opt-in Linux CPU dispatcher implementing the existing node's proof_executable API.

One operator-controlled directory, configuration and pinned binary per pool.
No network listener, no worker-supplied verifier and no publication authority.
The parent node still checks the exact journal and receipt before publishing.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "legacy/v4" if (ROOT / "legacy/v4").is_dir() else ROOT
PIN = BASE / "spec/EXECUTABLE_PROFILE.json"
BACKEND = "risc0-zkvm-3.2.0-succinct"
MIB = 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def limits(config):
    bounds = {"slots": (1, 8), "controller_slots": (0, 7), "threads": (1, 256),
              "address_mib": (256, 1048576), "free_mib": (1, 1048576), "segment_po2": (18, 20)}
    require(set(config) == set(bounds) | {"binary_sha256"}, "worker configuration fields")
    for field, (lo, hi) in bounds.items():
        value = config[field]
        require(type(value) is int and lo <= value <= hi, f"invalid {field}")
    require(config["controller_slots"] < config["slots"], "need a general slot")
    digest = config["binary_sha256"]
    require(type(digest) is str and len(digest) == 64 and
            all(c in "0123456789abcdef" for c in digest), "invalid binary pin")


def private(path):
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "use an operator-owned private 0700 worker folder")


def try_slot(home, config, kind):
    """Reserve dedicated controller slots first. Only OS locks establish ownership."""
    start = 0 if kind == "controller" else config["controller_slots"]
    for n in range(start, config["slots"]):
        path = home / f"slot-{n}"
        path.mkdir(mode=0o700, exist_ok=True)
        private(path)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            continue
        return path, fd
    return None


def binding(exe, config, env):
    with exe.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == config["binary_sha256"],
                "worker binary changed")
    pinned = json.loads(PIN.read_bytes())
    require(pinned["proof_profile"]["backend"] == BACKEND, "backend not supported")
    observed = subprocess.check_output([exe, "binding"], stdin=subprocess.DEVNULL,
                                       timeout=10, env=env)
    require(json.loads(observed) == pinned, "unapproved worker binding")
    return pinned


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("profile", "binding", "native", "controller"))
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    home = Path(os.environ["RLD_V5_WORKER_HOME"])
    require(sys.platform == "linux" and home.is_absolute(), "Linux and absolute worker path required")
    private(home)
    config = json.loads((home / "worker.json").read_bytes())
    limits(config)
    exe = home / "rld-prover"
    env = dict(PATH=os.defpath, HOME=str(home), LANG="C", RISC0_PROVER="local",
               RAYON_NUM_THREADS=str(config["threads"]))
    pinned = binding(exe, config, env)
    if args.command in ("profile", "binding"):
        require(args.input is None and args.output is None, "unexpected paths")
        print(json.dumps(pinned if args.command == "binding" else pinned["proof_profile"]))
        return
    require(args.input is not None and args.output is not None, "proof paths required")
    require(args.input.is_file() and 0 < args.input.stat().st_size <= 1024 * MIB
            and not os.path.lexists(args.output), "bounded witness and fresh output required")
    deadline = time.monotonic() + 30
    while (slot := try_slot(home, config, args.command)) is None:
        require(time.monotonic() < deadline, "all eligible slots occupied, node can retry")
        time.sleep(0.2)
    path, fd = slot
    require(shutil.disk_usage(path).free >= config["free_mib"] * MIB, "insufficient scratch space")
    env["TMPDIR"] = str(path)
    _, hard = resource.getrlimit(resource.RLIMIT_AS)
    bound = config["address_mib"] * MIB
    if hard != resource.RLIM_INFINITY:
        bound = min(bound, hard)
    resource.setrlimit(resource.RLIMIT_AS, (bound, bound))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.set_inheritable(fd, True)
    # exec preserves the node's process group, timeout, logs and slot lifetime.
    os.execve(exe, [exe, args.command, "--input", args.input, "--output", args.output,
                    "--segment-po2", str(config["segment_po2"])], env)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"Worker refused job: {exc}")
