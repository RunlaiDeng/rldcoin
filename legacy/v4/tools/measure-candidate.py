"""Print public guest measurements for review, without changing the active pin."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct

ROOT = Path(__file__).resolve().parents[1]
pin = runpy.run_path(str(ROOT / "tools/pin-executable-profile.py"))
require = pin["require"]


def measure(second, check=False):
    binding_path, = (ROOT / "target/debug/build").glob("rld-methods-*/out/binding.json")
    record = json.loads(binding_path.read_bytes())
    source, inventory = pin["inventory"]()
    require(record["source_digest"] == source and record["source_files"] == inventory,
            "guest inventory mismatch")
    artifacts = record["guest_artifacts"]
    require(artifacts["kernel_sha256"] == pin["KERNEL_SHA"], "wrong kernel")
    log = json.loads((second / "build.json").read_bytes())
    require(log["status"] == 0 and "-Dwarnings" in log["flags"] and
            {"--offline", "--locked", "--release"} <= set(log["command"]), "build flags")
    out = binding_path.parent
    rust = (out / "methods.rs").read_text()
    images = {}
    for role in ("native", "controller"):
        elf = (second / (role + ".elf")).read_bytes()
        product = (out / (role + ".bin")).read_bytes()
        require(elf == (out / "guests" / (role + ".elf")).read_bytes(), "different ELFs")
        require(hashlib.sha256(elf).hexdigest() == artifacts[role]["user_sha256"] == log[role],
                "ELF mismatch")
        require(hashlib.sha256(product).hexdigest() == artifacts[role]["program_sha256"],
                "program mismatch")
        words, = re.findall(role.upper() + r"_ID: \[u32; 8\] = (\[.*?\]);", rust)
        images[role + "_image"] = struct.pack("<8I", *json.loads(words)).hex()
    require(images["native_image"] != images["controller_image"], "identical images")
    if check:
        active = json.loads(pin["PIN"].read_bytes())
        require(record == {k: active[k] for k in record}, "source or artifact changed")
        require(all(active["proof_profile"][k] == v for k, v in images.items()),
                "unreviewed guest program")
    print("RLD-MEASUREMENT " + json.dumps(dict(source_digest=source,
          guest_artifacts=artifacts, images=images), sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("second", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    measure(args.second, args.check)
