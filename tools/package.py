"""Collect non-monetary profiles, console and operating notes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
exe = root / "target/release" / ("rld.exe" if os.name == "nt" else "rld")
net = json.loads(subprocess.check_output([exe, "network"]))
if net["development"] or net["monetary"] or net["domain"] != "open-research":
    raise SystemExit("unexpected executable profile")

if subprocess.run([exe, "--mainnet", "network"], capture_output=True).returncode == 0:
    raise SystemExit("refusing to include a monetary build in a test network package")

testnet = json.loads(subprocess.check_output([exe, "--testnet", "network"]))
if (testnet["development"] or testnet["monetary"] or not testnet["testnet"]
        or testnet["network"] != "17de0fa7768f711175ee0476ba89dd90f68ea5176bb972bcf79666f62a50abc0"
        or testnet["domain"] != "open-testnet-1" or testnet["genesis_allocation"] != "0"
        or testnet["issuance_cap_atoms"] != str(4_096_000_000 * 10**24)):
    raise SystemExit("unexpected public testnet profile")

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--dest", type=Path, default=root / "target/distribute",
                    help="new directory for the package")
dest = parser.parse_args().dest
dest.mkdir(exist_ok=False)
for src in [exe, root / "clients/open_node.py", root / "LICENSE", root / "README.md"]:
    shutil.copy2(src, dest / src.name)
(dest / "network.json").write_text(json.dumps(net, indent=2) + "\n", encoding="utf-8")
(dest / "testnet.json").write_text(json.dumps(testnet, indent=2) + "\n", encoding="utf-8")
rotation = json.loads(subprocess.check_output([exe, "--rotation", "network"]))
(dest / "rotation.json").write_text(json.dumps(rotation, indent=2) + "\n", encoding="utf-8")
for rel in ("docs/ECONOMY.zh-CN.md", "docs/RESOURCES.zh-CN.md", "docs/TESTNET.zh-CN.md",
            "docs/READINESS.zh-CN.md", "docs/OPERATIONS.zh-CN.md", "docs/RELEASE.zh-CN.md", "docs/HISTORY.zh-CN.md",
            "spec/OPEN_POW.md", "spec/ARCHIVE.md", "spec/V2.md", "spec/SPENDING.md",
            "tools/verify_release.py", "tools/soak.py", "tools/soak_test.py", "deploy/install_testnet.py"):
    (dest / rel).parent.mkdir(exist_ok=True)
    shutil.copy2(root / rel, dest / rel)
checksums = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(dest).as_posix()}\n"
             for f in sorted(dest.rglob("*")) if f.is_file()]
(dest / "SHA256SUMS").write_text("".join(checksums), encoding="ascii", newline="\n")
subprocess.run([sys.executable, "-IB", str(root / "tools/verify_release.py"), str(dest)], check=True)
