"""Collect only the open research client, console and operating notes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

root = Path(__file__).resolve().parents[1]
exe = root / "target/release" / ("rld.exe" if os.name == "nt" else "rld")
net = json.loads(subprocess.check_output([exe, "network"]))
if net["development"] or net["monetary"] or net["domain"] != "open-research":
    raise SystemExit("unexpected executable profile")

dest = root / "target/distribute"
dest.mkdir(exist_ok=False)
for src in [exe, root / "clients/open_node.py", root / "LICENSE", root / "README.md",
            root / "docs/OPERATIONS.zh-CN.md", root / "spec/OPEN_POW.md"]:
    shutil.copy2(src, dest / src.name)
(dest / "network.json").write_text(json.dumps(net, indent=2) + "\n", encoding="utf-8")
checksums = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n"
             for f in sorted(dest.iterdir())]
(dest / "SHA256SUMS").write_text("".join(checksums), encoding="ascii", newline="\n")
