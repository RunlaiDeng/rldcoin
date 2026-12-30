"""Build or check an isolated, zero-balance V5 stack. Linux, no mining or payments."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_admission
import check_contact
import check_tls
import stage
import longrun


def run(root, binaries, validators, long_run=False, *, native=False, workspace=False):
    source = root / "source"
    if workspace:
        if native or long_run:
            raise ValueError("choose the workspace or a historical experiment")
        source = HERE.parents[2]
        digest = subprocess.check_output([sys.executable, "-I", "-B", source / "tools/pin-executable-profile.py"],
                                         text=True).strip()
        long_run = True
    elif native:
        sys.path.insert(0, str(HERE.parent))
        from native.stage import stage as native_stage
        digest = native_stage(source)
        long_run = True
    else:
        digest = stage.stage(source, long_run=long_run)
    backend = longrun.BACKEND if long_run else stage.BACKEND
    vm = source / "tools/research-vm"
    work = root / "ledger"
    if binaries is None:
        subprocess.run(["cargo", "build", "--release", "--locked", "-p", "rld",
                        "--bin", "rld"], cwd=source, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(root / "target")))
        binaries = root / "target/release"
    binary = binaries / "rld"
    common = ["--work", str(work), "--bin-dir", str(binaries)]
    python = [sys.executable, "-I", "-B"]

    def step(name, *args):
        start = time.monotonic()
        data = json.loads(subprocess.check_output([*python, vm / "genesis.py", name, *common,
                                                   *args], timeout=1500))
        return data, round(time.monotonic() - start, 3)

    manifest, elapsed = step("prepare", "--validators", str(validators), "--full-replay")
    if (manifest["inventory_keys"] != validators * 131072 or manifest["source_digest"] != digest
            or manifest["full_replay"] is not True):
        raise ValueError("unexpected inventory")
    interop = check_admission.verify(work, binary)
    admission, _ = step("prove")
    initial, _ = step("init")
    if (admission["status"] != "FULL_INVENTORY_VERIFIED"
            or initial["backend"] != backend or initial["network"] != "research"
            or initial["height"] != 0 or initial["issued_RLD"] != "0"):
        raise ValueError("unexpected initial state")

    command = [*python, vm / "network.py"]
    with subprocess.Popen([*command, "run", *common], stdout=subprocess.DEVNULL) as supervisor:
        try:
            end = time.monotonic() + 300
            while not (work / "endpoints.json").exists():
                if supervisor.poll() is not None or time.monotonic() >= end:
                    raise RuntimeError("network startup failed")
                time.sleep(0.5)
            tls = check_tls.probe(binary, work)
            contact = check_contact.verify(work)
            status = json.loads(subprocess.check_output([*command, "status", "--work", work],
                                                        timeout=30))
            if (not status["synchronized"] or len(status["nodes"]) != validators + 1
                    or status["currency"] != initial["currency"]
                    or any(row["height"] != 0 for row in status["nodes"].values())):
                raise ValueError("unsynchronized nodes")
        finally:
            if supervisor.poll() is None:
                supervisor.terminate()
                supervisor.wait(timeout=60)
    return dict(backend=backend, source_digest=digest, validators=validators,
                synchronized_nodes=len(status["nodes"]), height=0, issued_RLD="0",
                inventory_keys=manifest["inventory_keys"], witness_bytes=manifest["witness_bytes"],
                prepare_wall_seconds=elapsed, inventory_check_seconds=admission["elapsed_seconds"],
                tls=tls, **contact, **interop)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, help="directory containing an already built V5 rld")
    parser.add_argument("--validators", type=int, choices=[1, 4], default=4)
    parser.add_argument("--workspace", action="store_true", help="test the checked-in native V5 build")
    parser.add_argument("--long-run", action="store_true")
    parser.add_argument("--native", action="store_true",
                        help="stage the isolated V5 segmented host without a VM")
    args = parser.parse_args()
    if sys.platform != "linux":
        sys.exit("Linux required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="rld-v5-") as folder:
        print(json.dumps(run(Path(folder), args.bin_dir.resolve() if args.bin_dir else None,
                             args.validators, args.long_run, native=args.native, workspace=args.workspace), indent=2))
