"""Derive a proposal or build a separate, pinned release kit. Never starts a node."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from verify_release import MAINNET, PRODUCTION, check_profile, inventory, pinned, profile, verify

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target/mainnet"


def build(start, network, dest):
    expected = pinned(start, network)
    if dest.exists():
        raise ValueError("use a new package directory")
    env = dict(os.environ, RLD_MAINNET_START=str(start), RLD_MAINNET_ID=network)
    subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "--bin", "rld",
                    "--target-dir", TARGET], cwd=ROOT, env=env, check=True)
    binary = TARGET / "release" / ("rld.exe" if os.name == "nt" else "rld")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        kit = Path(tmp) / "kit"
        kit.mkdir()
        exe = kit / binary.name
        shutil.copy2(binary, exe)
        check_profile(subprocess.check_output([exe, "mainnet-plan", "--start", str(start)]),
                      profile(MAINNET, start, 64, plan=True))
        check_profile(subprocess.check_output([exe, "--mainnet", "network"]), expected)
        for name in PRODUCTION - {"mainnet.json"}:
            src = ROOT / ("clients/open_node.py" if name == "open_node.py" else name)
            (kit / name).parent.mkdir(exist_ok=True)
            shutil.copy2(src, kit / name)
        (kit / "mainnet.json").write_text(json.dumps(expected, indent=2, ensure_ascii=False) + "\n",
                                          encoding="utf-8", newline="\n")
        (kit / "SHA256SUMS").write_bytes(inventory(kit))
        result = verify(kit, start, network)
        kit.rename(dest)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan_cmd = commands.add_parser("plan")
    build_cmd = commands.add_parser("build")
    for cmd in (plan_cmd, build_cmd):
        cmd.add_argument("--start", type=int, required=True, help="public Unix second")
    build_cmd.add_argument("--network", required=True, help="public genesis ID, verified before compilation")
    build_cmd.add_argument("--dest", type=Path, default=ROOT / "target/mainnet-kit")
    args = parser.parse_args()
    try:
        if args.command == "plan":
            sys.stdout.reconfigure(encoding="utf-8")
            print(json.dumps(profile(MAINNET, args.start, 64, plan=True), ensure_ascii=False))
        else:
            print(json.dumps(build(args.start, args.network, args.dest)))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
